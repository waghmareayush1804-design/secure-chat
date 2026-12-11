package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return parsed
}

func main() {
	cfg := DefaultConfig()
	flag.StringVar(&cfg.Host, "host", envOrDefault("RELAY_HOST", DefaultHost), "TCP host to bind")
	flag.IntVar(&cfg.Port, "port", envIntOrDefault("RELAY_PORT", DefaultPort), "TCP port to bind")
	flag.IntVar(&cfg.MaxClients, "max-clients", DefaultMaxClients, "Maximum concurrent peers (0 = unlimited)")
	flag.IntVar(
		&cfg.MaxFrameBytes,
		"max-frame-bytes",
		DefaultMaxFrameBytes,
		"Maximum allowed frame payload bytes",
	)
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags)
	logger.Println(ExperimentalWarning)
	cfg.Logger = logger

	relay := NewRelay(cfg)
	if _, err := relay.Listen(); err != nil {
		logger.Fatalf("Failed to bind relay: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- relay.Serve(ctx)
	}()

	select {
	case <-ctx.Done():
		logger.Println("Shutdown signal received; stopping relay...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := relay.Shutdown(shutdownCtx); err != nil {
			logger.Printf("Relay shutdown error: %v", err)
		}
		<-errCh
	case err := <-errCh:
		if err != nil {
			logger.Fatalf("Relay server error: %v", err)
		}
	}
}
