package terminator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type echoBackend struct {
	addr string
	log  *syncBuffer
}

func (b *echoBackend) start(t *testing.T) net.Listener {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() != "root" {
				return nil, fmt.Errorf("unknown user %q", c.User())
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b.addr = ln.Addr().String()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, requests, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range requests {
							switch req.Type {
							case "exec":
								var payload struct{ Command string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								_ = req.Reply(true, nil)
								_, _ = io.WriteString(ch, "backend-exec:"+payload.Command)
								sendExit(ch, 0)
								_ = ch.Close()
								return
							case "pty-req":
								_ = req.Reply(true, nil)
							case "shell":
								_ = req.Reply(true, nil)
								time.Sleep(50 * time.Millisecond)
								_, _ = io.WriteString(ch, "backend-shell-ready")
								sendExit(ch, 0)
								_ = ch.Close()
								return
							default:
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	return ln
}

func newBackendTerminator(t *testing.T, backendAddr string) (addr string, log *syncBuffer, stop func()) {
	t.Helper()
	return newBackendTerminatorUser(t, backendAddr, "")
}

func newBackendTerminatorUser(t *testing.T, backendAddr, backendUser string) (addr string, log *syncBuffer, stop func()) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	log = &syncBuffer{}
	term, err := New(Config{
		Signer:  signer,
		Logger:  NewEventLogger(log),
		Backend: &Backend{Addr: backendAddr, User: backendUser},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = term.Serve(ctx, ln)
	}()
	stop = func() {
		cancel()
		_ = ln.Close()
		<-done
	}
	return ln.Addr().String(), log, stop
}

func TestBackendExecIsRelayed(t *testing.T) {
	backend := &echoBackend{}
	ln := backend.start(t)
	defer ln.Close()
	addr, log, stop := newBackendTerminator(t, backend.addr)
	defer stop()

	client := dial(t, addr)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("uname -a")
	if err != nil {
		t.Fatalf("output: %v", err)
	}
	if string(out) != "backend-exec:uname -a" {
		t.Fatalf("unexpected backend output %q", out)
	}
	waitFor(t, log, `"command":"uname -a"`, 2*time.Second)
	waitFor(t, log, `"password":"hunter2"`, 2*time.Second)
}

func TestBackendShellIsRelayed(t *testing.T) {
	backend := &echoBackend{}
	ln := backend.start(t)
	defer ln.Close()
	addr, log, stop := newBackendTerminator(t, backend.addr)
	defer stop()

	client := dial(t, addr)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	// Close the write side immediately: the backend must still be able to
	// deliver its output. A regression here broke interactive sessions.
	_ = stdin.Close()
	buf := make([]byte, 64)
	n, err := stdout.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Contains(buf[:n], []byte("backend-shell-ready")) {
		t.Fatalf("unexpected shell output %q", buf[:n])
	}
	_ = sess.Close()
	waitFor(t, log, `"event":"connect"`, 2*time.Second)
}

func TestBackendUsesConfiguredUser(t *testing.T) {
	backend := &echoBackend{}
	ln := backend.start(t)
	defer ln.Close()
	addr, log, stop := newBackendTerminatorUser(t, backend.addr, "root")
	defer stop()

	client := dialUser(t, addr, "admin")
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("whoami")
	if err != nil {
		t.Fatalf("output: %v", err)
	}
	if string(out) != "backend-exec:whoami" {
		t.Fatalf("unexpected backend output %q", out)
	}
	waitFor(t, log, `"event":"auth"`, 2*time.Second)
}

func dialUser(t *testing.T, addr, user string) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return client
}
