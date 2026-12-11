package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const (
	DefaultHost            = "127.0.0.1"
	DefaultPort            = 5000
	DefaultMaxClients      = 100
	DefaultMaxFrameBytes   = 16 * 1024 * 1024 // 16 MiB, matching crypto_client.MAX_PACKET_SIZE
	DefaultMaxPendingQueue = 100              // Matching server.MAX_PENDING_PAYLOADS
	DefaultWriteTimeout    = 10 * time.Second

	ExperimentalWarning = "WARNING: Project Armadillo is an experimental research prototype " +
		"and has not undergone an independent cryptographic audit. Do not rely on it for " +
		"life-safety or production high-assurance communications."
)

// Config configures the blind zero-knowledge TCP relay.
type Config struct {
	Host            string
	Port            int
	MaxClients      int
	MaxFrameBytes   int
	MaxPendingQueue int
	WriteTimeout    time.Duration
	Logger          *log.Logger
}

// DefaultConfig returns defaults aligned with server.py and crypto_client.py.
func DefaultConfig() Config {
	return Config{
		Host:            DefaultHost,
		Port:            DefaultPort,
		MaxClients:      DefaultMaxClients,
		MaxFrameBytes:   DefaultMaxFrameBytes,
		MaxPendingQueue: DefaultMaxPendingQueue,
		WriteTimeout:    DefaultWriteTimeout,
	}
}

type peerConn struct {
	conn      net.Conn
	addr      string
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (p *peerConn) closeConn() {
	p.closeOnce.Do(func() {
		_ = p.conn.Close()
	})
}

func (p *peerConn) writeFrame(framed []byte, timeout time.Duration) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.writeFrameLocked(framed, timeout)
}

func (p *peerConn) writeFrameLocked(framed []byte, timeout time.Duration) error {
	if timeout > 0 {
		if err := p.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		defer func() { _ = p.conn.SetWriteDeadline(time.Time{}) }()
	}

	written := 0
	for written < len(framed) {
		n, err := p.conn.Write(framed[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

type pendingPayload struct {
	sender *peerConn
	framed []byte
}

// Relay is a blind, length-prefixed TCP relay server.
// It never parses, inspects, or modifies encrypted frame bodies.
type Relay struct {
	cfg     Config
	logger  *log.Logger
	mu      sync.Mutex
	ln      net.Listener
	closed  bool
	peers   map[*peerConn]struct{}
	pending []pendingPayload
	wg      sync.WaitGroup
}

// NewRelay constructs a blind TCP Relay with validated configuration.
func NewRelay(cfg Config) *Relay {
	if cfg.Host == "" {
		cfg.Host = DefaultHost
	}
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.MaxPendingQueue <= 0 {
		cfg.MaxPendingQueue = DefaultMaxPendingQueue
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	return &Relay{
		cfg:    cfg,
		logger: logger,
		peers:  make(map[*peerConn]struct{}),
	}
}

// Listen binds the TCP listener and returns the resolved address (useful when Port == 0).
func (r *Relay) Listen() (net.Addr, error) {
	addr := net.JoinHostPort(r.cfg.Host, fmt.Sprintf("%d", r.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return nil, errors.New("relay already closed")
	}
	r.ln = ln
	r.mu.Unlock()
	r.logger.Printf("Zero-knowledge Go relay listening on %s", ln.Addr().String())
	return ln.Addr(), nil
}

// Serve accepts incoming connections until ctx is canceled or Shutdown is called.
func (r *Relay) Serve(ctx context.Context) error {
	r.mu.Lock()
	ln := r.ln
	r.mu.Unlock()
	if ln == nil {
		if _, err := r.Listen(); err != nil {
			return err
		}
		r.mu.Lock()
		ln = r.ln
		r.mu.Unlock()
	}

	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-ctx.Done():
			_ = r.Shutdown(context.Background())
		case <-stopWatcher:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			isClosed := r.closed
			r.mu.Unlock()
			if isClosed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		r.acceptPeer(conn)
	}
}

func (r *Relay) acceptPeer(conn net.Conn) {
	peer := &peerConn{
		conn: conn,
		addr: conn.RemoteAddr().String(),
	}

	// Hold writeMu while registering so buffered frames always precede live broadcasts.
	peer.writeMu.Lock()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		peer.writeMu.Unlock()
		peer.closeConn()
		return
	}
	if r.cfg.MaxClients > 0 && len(r.peers) >= r.cfg.MaxClients {
		r.mu.Unlock()
		peer.writeMu.Unlock()
		r.logger.Printf("Rejected client %s: max_clients=%d reached", peer.addr, r.cfg.MaxClients)
		peer.closeConn()
		return
	}
	r.peers[peer] = struct{}{}
	r.logger.Printf("Client %s connected", peer.addr)

	var toDeliver [][]byte
	remaining := r.pending[:0]
	for _, item := range r.pending {
		if item.sender != peer {
			toDeliver = append(toDeliver, item.framed)
		} else {
			remaining = append(remaining, item)
		}
	}
	r.pending = remaining
	r.mu.Unlock()

	for _, framed := range toDeliver {
		if err := peer.writeFrameLocked(framed, r.cfg.WriteTimeout); err != nil {
			peer.writeMu.Unlock()
			r.removePeer(peer)
			return
		}
		r.logger.Printf("Delivered %d buffered bytes to new peer %s", len(framed), peer.addr)
	}
	peer.writeMu.Unlock()

	r.wg.Add(1)
	go r.handlePeer(peer)
}

func (r *Relay) removePeer(peer *peerConn) {
	r.mu.Lock()
	_, wasActive := r.peers[peer]
	if wasActive {
		delete(r.peers, peer)
		filtered := r.pending[:0]
		for _, item := range r.pending {
			if item.sender != peer {
				filtered = append(filtered, item)
			}
		}
		r.pending = filtered
	}
	r.mu.Unlock()

	if wasActive {
		r.logger.Printf("Client %s disconnected", peer.addr)
	}
	peer.closeConn()
}

func (r *Relay) handlePeer(peer *peerConn) {
	defer r.wg.Done()
	defer r.removePeer(peer)

	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(peer.conn, lenBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				r.logger.Printf("Read header error from %s: %v", peer.addr, err)
			}
			return
		}

		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen == 0 || int(frameLen) > r.cfg.MaxFrameBytes {
			r.logger.Printf(
				"Rejected frame from %s: length %d outside [1, %d]",
				peer.addr,
				frameLen,
				r.cfg.MaxFrameBytes,
			)
			return
		}

		framed := make([]byte, 4+int(frameLen))
		copy(framed[:4], lenBuf[:])
		if _, err := io.ReadFull(peer.conn, framed[4:]); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				r.logger.Printf("Read body error from %s: %v", peer.addr, err)
			}
			return
		}

		r.relayFrame(peer, framed)
	}
}

func (r *Relay) relayFrame(sender *peerConn, framed []byte) {
	r.mu.Lock()
	recipients := make([]*peerConn, 0, len(r.peers))
	for p := range r.peers {
		if p != sender {
			recipients = append(recipients, p)
		}
	}
	if len(recipients) == 0 {
		if len(r.pending) < r.cfg.MaxPendingQueue {
			r.pending = append(r.pending, pendingPayload{sender: sender, framed: framed})
			r.logger.Printf(
				"No recipients available; buffered %d bytes for next connected peer",
				len(framed),
			)
		} else {
			r.logger.Printf("Pending payload queue full; dropped %d bytes", len(framed))
		}
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	for _, recipient := range recipients {
		if err := recipient.writeFrame(framed, r.cfg.WriteTimeout); err != nil {
			r.removePeer(recipient)
		}
	}
	r.logger.Printf("Relayed frame of %d bytes", len(framed))
}

// PeerCount returns the current number of active connected clients.
func (r *Relay) PeerCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.peers)
}

// Shutdown gracefully stops accepting connections, closes active peers, and waits for handlers.
func (r *Relay) Shutdown(ctx context.Context) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	ln := r.ln
	activePeers := make([]*peerConn, 0, len(r.peers))
	for p := range r.peers {
		activePeers = append(activePeers, p)
	}
	r.peers = make(map[*peerConn]struct{})
	r.pending = nil
	r.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, p := range activePeers {
		p.closeConn()
	}

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
