package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jordi-murgo/fail2trap/internal/terminator"
)

func main() {
	var (
		listen    = flag.String("listen", "127.0.0.1:2222", "listen address")
		agentSock = flag.String("agent-sock", os.Getenv("SSH_AUTH_SOCK"), "ssh-agent socket that holds the host key")
		fp        = flag.String("host-key-fingerprint", "", "SHA256 fingerprint of the host key in the agent (optional; default: first identity)")
		version   = flag.String("server-version", "", "SSH banner (default: a Debian 12 OpenSSH version string)")
		maxConns  = flag.Int("max-conns", 128, "maximum concurrent connections")
	)
	flag.Parse()

	if *agentSock == "" {
		fmt.Fprintln(os.Stderr, "no agent socket: set --agent-sock or SSH_AUTH_SOCK")
		os.Exit(2)
	}

	signer, err := terminator.AgentSigner(*agentSock, *fp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}

	log := terminator.NewEventLogger(os.Stdout)
	t, err := terminator.New(terminator.Config{
		Listen:        *listen,
		Signer:        signer,
		Logger:        log,
		ServerVersion: *version,
		MaxConns:      *maxConns,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	log.Emit("start", map[string]any{
		"listen":      *listen,
		"host_key_fp": terminator.Fingerprint(signer.PublicKey()),
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := t.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
