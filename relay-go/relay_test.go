package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"sync"
	"testing"
	"time"
)

func writeTestFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
}

func readTestFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	length := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return buf
}

func startTestRelay(t *testing.T, cfg Config) (*Relay, string, context.CancelFunc) {
	t.Helper()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	cfg.Logger = log.New(io.Discard, "", 0)

	relay := NewRelay(cfg)
	addr, err := relay.Listen()
	if err != nil {
		t.Fatalf("relay.Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- relay.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		if err := relay.Shutdown(shutCtx); err != nil {
			t.Errorf("relay.Shutdown: %v", err)
		}
		if err := <-serveErr; err != nil {
			t.Errorf("relay.Serve: %v", err)
		}
	})

	return relay, addr.String(), cancel
}

func TestConcurrentClientRelayingAndBlindForwarding(t *testing.T) {
	_, addr, _ := startTestRelay(t, DefaultConfig())

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// Allow both peers to register before concurrent bidirectional burst
	time.Sleep(50 * time.Millisecond)

	const count = 20
	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			msg := []byte{0x02, 0x03, 0x01, byte(i)}
			writeTestFrame(t, c1, msg)
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			msg := []byte{0x02, 0x03, 0x02, byte(i)}
			writeTestFrame(t, c2, msg)
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			got := readTestFrame(t, c2)
			want := []byte{0x02, 0x03, 0x01, byte(i)}
			if !bytes.Equal(got, want) {
				t.Errorf("c2 frame %d mismatch: got %x want %x", i, got, want)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			got := readTestFrame(t, c1)
			want := []byte{0x02, 0x03, 0x02, byte(i)}
			if !bytes.Equal(got, want) {
				t.Errorf("c1 frame %d mismatch: got %x want %x", i, got, want)
			}
		}
	}()

	wg.Wait()
}

func TestBufferingForSubsequentPeer(t *testing.T) {
	_, addr, _ := startTestRelay(t, DefaultConfig())

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	time.Sleep(30 * time.Millisecond)
	preArrival := []byte("v2-buffered-hello-init")
	writeTestFrame(t, c1, preArrival)
	time.Sleep(50 * time.Millisecond)

	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	got := readTestFrame(t, c2)
	if !bytes.Equal(got, preArrival) {
		t.Fatalf("buffered payload mismatch: got %q want %q", got, preArrival)
	}
}

func TestOversizedFrameRejected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxFrameBytes = 128
	relay, addr, _ := startTestRelay(t, cfg)

	badPeer, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial badPeer: %v", err)
	}
	defer badPeer.Close()

	goodPeer, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial goodPeer: %v", err)
	}
	defer goodPeer.Close()

	time.Sleep(50 * time.Millisecond)

	// Send header claiming 512 bytes (> MaxFrameBytes=128)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 512)
	if _, err := badPeer.Write(hdr[:]); err != nil {
		t.Fatalf("write oversized header: %v", err)
	}

	// Relay must close badPeer without forwarding to goodPeer
	_ = badPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	var sink [8]byte
	if _, err := badPeer.Read(sink[:]); err == nil {
		t.Fatalf("expected badPeer connection to be closed after oversized frame")
	}

	_ = goodPeer.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := goodPeer.Read(sink[:]); err == nil {
		t.Fatalf("expected no bytes forwarded to goodPeer")
	}

	if gotPeers := relay.PeerCount(); gotPeers != 1 {
		t.Fatalf("expected 1 remaining peer, got %d", gotPeers)
	}
}

func TestMaxClientsAndDisconnectResilience(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxClients = 2
	relay, addr, _ := startTestRelay(t, cfg)

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	time.Sleep(50 * time.Millisecond)
	if relay.PeerCount() != 2 {
		t.Fatalf("expected 2 peers, got %d", relay.PeerCount())
	}

	// 3rd client must be rejected immediately
	c3, err := net.Dial("tcp", addr)
	if err == nil {
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		var probe [4]byte
		if _, rerr := c3.Read(probe[:]); rerr == nil {
			t.Fatalf("expected 3rd client to be closed when max_clients=2")
		}
	}

	// Abruptly close c1; c2 remains usable and buffers next frame cleanly
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)
	if relay.PeerCount() != 1 {
		t.Fatalf("expected 1 peer after c1 close, got %d", relay.PeerCount())
	}

	writeTestFrame(t, c2, []byte("still-alive"))
	time.Sleep(30 * time.Millisecond)
}

func TestGracefulShutdown(t *testing.T) {
	relay, addr, _ := startTestRelay(t, DefaultConfig())

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	time.Sleep(40 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := relay.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [8]byte
	if _, err := c1.Read(buf[:]); err == nil {
		t.Fatalf("expected client socket to close on Shutdown")
	}
	if relay.PeerCount() != 0 {
		t.Fatalf("expected 0 peers after Shutdown, got %d", relay.PeerCount())
	}
}
