package terminator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newTestTerminator(t *testing.T) (addr string, log *syncBuffer, stop func()) {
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
		Signer: signer,
		Logger: NewEventLogger(log),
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

func dial(t *testing.T, addr string) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return client
}

func waitFor(t *testing.T, log *syncBuffer, substr string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(log.String(), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %q in log:\n%s", substr, log.String())
}

func TestPasswordAuthIsAcceptedAndLogged(t *testing.T) {
	addr, log, stop := newTestTerminator(t)
	defer stop()

	client := dial(t, addr)
	defer client.Close()

	waitFor(t, log, `"method":"password"`, 2*time.Second)
	waitFor(t, log, `"password":"hunter2"`, 2*time.Second)
	waitFor(t, log, `"event":"connect"`, 2*time.Second)
}

func TestExecIsCapturedAndNeverExecuted(t *testing.T) {
	addr, log, stop := newTestTerminator(t)
	defer stop()

	client := dial(t, addr)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("id; rm -rf /")
	if err != nil {
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 127 {
			t.Fatalf("output: %v", err)
		}
	}
	if !strings.Contains(string(out), "command not found") {
		t.Fatalf("expected canned output, got %q", out)
	}
	waitFor(t, log, `"command":"id; rm -rf /"`, 2*time.Second)
}

func TestShellCapturesCommands(t *testing.T) {
	addr, log, stop := newTestTerminator(t)
	defer stop()

	client := dial(t, addr)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	if _, err := io.WriteString(stdin, "whoami\r\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, log, `"command":"whoami"`, 2*time.Second)
	_ = stdin.Close()
	_ = sess.Close()
}

func TestAllLogLinesAreValidJSON(t *testing.T) {
	addr, log, stop := newTestTerminator(t)
	defer stop()

	client := dial(t, addr)
	sess, _ := client.NewSession()
	_, _ = sess.Output("uptime")
	_ = client.Close()
	waitFor(t, log, `"event":"command"`, 2*time.Second)

	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if line == "" {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if _, ok := v["event"]; !ok {
			t.Fatalf("line without event: %q", line)
		}
	}
}

func TestTrapCredentials(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	term, err := New(Config{
		Signer:        signer,
		Logger:        NewEventLogger(log),
		AllowedLogins: []LoginCredential{{User: "root", Password: "123456"}},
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
	defer func() {
		cancel()
		_ = ln.Close()
		<-done
	}()
	addr := ln.Addr().String()

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("trap credential was rejected: %v", err)
	}
	_ = client.Close()
	waitFor(t, log, `"accepted":true`, 2*time.Second)
	waitFor(t, log, `"reason":"trap"`, 2*time.Second)

	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("password")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		t.Fatal("wrong password was accepted")
	}
	waitFor(t, log, `"accepted":false`, 2*time.Second)

	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "admin",
		Auth:            []ssh.AuthMethod{ssh.Password("123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		t.Fatal("trap password for a different user was accepted")
	}
	waitFor(t, log, `"user":"admin"`, 2*time.Second)
}

func TestTrapCredentialsRejectPublicKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	term, err := New(Config{
		Signer:        signer,
		Logger:        NewEventLogger(log),
		AllowedLogins: []LoginCredential{{User: "root", Password: "123456"}},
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
	defer func() {
		cancel()
		_ = ln.Close()
		<-done
	}()

	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err == nil {
		t.Fatal("public key was accepted while trap credentials are active")
	}
	waitFor(t, log, `"method":"publickey"`, 2*time.Second)
	waitFor(t, log, `"accepted":false`, 2*time.Second)
}

func TestFingerprintFormat(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	if fp := Fingerprint(signer.PublicKey()); !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected fingerprint %q", fp)
	}
}
