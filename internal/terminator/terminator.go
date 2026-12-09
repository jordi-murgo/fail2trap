package terminator

import (
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// Config holds the terminator settings.
type Config struct {
	Listen           string
	Signer           ssh.Signer
	Logger           *EventLogger
	ServerVersion    string
	MaxConns         int
	HandshakeTimeout time.Duration
	IdleTimeout      time.Duration
	// Backend, when non-nil, forwards every session to a honeypot engine
	// (e.g. Cowrie) instead of using the built-in fake shell.
	Backend *Backend
	// AllowedLogins, when non-empty, restricts password auth to these exact
	// user/password pairs. Empty means any password is accepted (observe-only).
	AllowedLogins []LoginCredential
}

// Terminator is an SSH transport terminator.
type Terminator struct {
	cfg  Config
	sshc *ssh.ServerConfig
	sem  chan struct{}
}

// New builds a terminator. The signer is normally AgentSigner(...); tests pass
// an in-memory signer.
func New(cfg Config) (*Terminator, error) {
	if cfg.Signer == nil {
		return nil, fmt.Errorf("a host key signer is required")
	}
	if cfg.Logger == nil {
		return nil, fmt.Errorf("a logger is required")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 128
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 20 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.ServerVersion == "" {
		cfg.ServerVersion = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
	}

	sshc := &ssh.ServerConfig{
		ServerVersion: cfg.ServerVersion,
		MaxAuthTries:  10,
	}
	// AddHostKey panics on an invalid signer; a wrong agent identity is caught
	// earlier by AgentSigner.
	sshc.AddHostKey(cfg.Signer)
	// This is a honeypot: every attempt is logged. With AllowedLogins empty any
	// password is accepted; when set, only the configured pairs get in.
	sshc.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		allowed, reason := cfg.passwordAllowed(c.User(), string(pass))
		cfg.Logger.Emit("auth", map[string]any{
			"src_ip": srcIP(c.RemoteAddr()), "user": c.User(),
			"method": "password", "password": string(pass),
			"accepted": allowed, "reason": reason,
		})
		if !allowed {
			return nil, fmt.Errorf("invalid credentials")
		}
		return &ssh.Permissions{}, nil
	}
	sshc.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		allowed := len(cfg.AllowedLogins) == 0
		reason := "open"
		if !allowed {
			reason = "denied"
		}
		cfg.Logger.Emit("auth", map[string]any{
			"src_ip": srcIP(c.RemoteAddr()), "user": c.User(),
			"method": "publickey", "key_type": key.Type(),
			"key_fp":   ssh.FingerprintSHA256(key),
			"accepted": allowed, "reason": reason,
		})
		if !allowed {
			return nil, fmt.Errorf("invalid credentials")
		}
		return &ssh.Permissions{}, nil
	}

	return &Terminator{cfg: cfg, sshc: sshc, sem: make(chan struct{}, cfg.MaxConns)}, nil
}

// Run listens on cfg.Listen and serves until ctx is cancelled.
func (t *Terminator) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", t.cfg.Listen)
	if err != nil {
		return err
	}
	return t.Serve(ctx, ln)
}

// Serve accepts connections on ln until ctx is cancelled.
func (t *Terminator) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		select {
		case t.sem <- struct{}{}:
		default:
			_ = raw.Close()
			t.cfg.Logger.Emit("reject", map[string]any{"reason": "max_conns"})
			continue
		}
		go func() {
			defer func() { <-t.sem }()
			t.handle(raw)
		}()
	}
}

func (t *Terminator) handle(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(t.cfg.HandshakeTimeout))

	conn, chans, reqs, err := ssh.NewServerConn(raw, t.sshc)
	if err != nil {
		t.cfg.Logger.Emit("handshake_fail", map[string]any{
			"src_ip": srcIP(raw.RemoteAddr()), "error": err.Error(),
		})
		return
	}
	defer conn.Close()
	_ = raw.SetDeadline(time.Now().Add(t.cfg.IdleTimeout))

	t.cfg.Logger.Emit("connect", map[string]any{
		"src_ip":         srcIP(raw.RemoteAddr()),
		"client_version": string(conn.ClientVersion()),
		"session_id":     fmt.Sprintf("%x", conn.SessionID()),
		"user":           conn.User(),
	})
	go ssh.DiscardRequests(reqs)

	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go t.handleSession(conn, ch, requests)
	}
}

type execRequest struct {
	Command string
}

func (t *Terminator) handleSession(conn *ssh.ServerConn, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	src := srcIP(conn.RemoteAddr())

	if t.cfg.Backend != nil {
		t.bridgeSession(conn, ch, requests, src)
		return
	}

	for req := range requests {
		switch req.Type {
		case "pty-req", "env", "window-change":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			go t.runShell(src, conn.User(), ch)
		case "exec":
			var payload execRequest
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			t.cfg.Logger.Emit("command", map[string]any{
				"src_ip": src, "user": conn.User(), "command": payload.Command, "mode": "exec",
			})
			_ = req.Reply(true, nil)
			writeLine(ch, "bash: "+payload.Command+": command not found")
			sendExit(ch, 127)
			_ = ch.Close()
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func srcIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (c Config) passwordAllowed(user, password string) (bool, string) {
	if len(c.AllowedLogins) == 0 {
		return true, "open"
	}
	for _, cred := range c.AllowedLogins {
		if cred.User == user && cred.Password == password {
			return true, "trap"
		}
	}
	return false, "denied"
}

type exitStatus struct {
	Status uint32
}

// sendExit tells the client the command finished, the way a real shell does.
func sendExit(ch ssh.Channel, status uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{Status: status}))
}
