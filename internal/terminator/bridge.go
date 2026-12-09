package terminator

import (
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

type ptyRequest struct {
	Term    string
	Columns uint32
	Rows    uint32
	Width   uint32
	Height  uint32
	Modes   string
}

// bridgeSession relays one attacker session to the honeypot engine. The
// attacker's authentication is accepted locally (and logged); the engine gets a
// fresh SSH session with the same username so it can run its own emulation.
func (t *Terminator) bridgeSession(conn *ssh.ServerConn, ch ssh.Channel, requests <-chan *ssh.Request, src string) {
	user := conn.User()
	if t.cfg.Backend.User != "" {
		user = t.cfg.Backend.User
	}
	var (
		client    *ssh.Client
		session   *ssh.Session
		stdin     io.WriteCloser
		started   bool
		closeOnce sync.Once
	)
	closeBackend := func() {
		closeOnce.Do(func() {
			if session != nil {
				_ = session.Close()
			}
			if client != nil {
				_ = client.Close()
			}
		})
	}
	defer closeBackend()

	connect := func() error {
		if client != nil {
			return nil
		}
		c, err := t.cfg.Backend.Connect(user, conn.RemoteAddr(), conn.LocalAddr())
		if err != nil {
			t.cfg.Logger.Emit("backend_error", map[string]any{"src_ip": src, "error": err.Error()})
			return err
		}
		client = c
		s, err := client.NewSession()
		if err != nil {
			t.cfg.Logger.Emit("backend_error", map[string]any{"src_ip": src, "error": err.Error()})
			return err
		}
		session = s
		return nil
	}

	startShell := func() error {
		if started {
			return nil
		}
		if err := connect(); err != nil {
			return err
		}
		in, err := session.StdinPipe()
		if err != nil {
			return err
		}
		stdin = in
		stdout, err := session.StdoutPipe()
		if err != nil {
			return err
		}
		stderr, err := session.StderrPipe()
		if err != nil {
			return err
		}
		go func() { _, _ = io.Copy(ch, stdout) }()
		go func() { _, _ = io.Copy(ch.Stderr(), stderr) }()
		go func() {
			_, _ = io.Copy(stdin, ch)
			if cw, ok := stdin.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		started = true
		return nil
	}

	for req := range requests {
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			if err := connect(); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			err := session.RequestPty(p.Term, int(p.Rows), int(p.Columns), ssh.TerminalModes{})
			_ = req.Reply(err == nil, nil)
		case "shell":
			_ = req.Reply(true, nil)
			if err := startShell(); err != nil {
				_ = ch.Close()
				return
			}
			if err := session.Shell(); err != nil {
				t.cfg.Logger.Emit("backend_error", map[string]any{"src_ip": src, "error": err.Error()})
				_ = ch.Close()
				return
			}
		case "exec":
			var payload execRequest
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			t.cfg.Logger.Emit("command", map[string]any{
				"src_ip": src, "user": user, "command": payload.Command, "mode": "exec",
			})
			_ = req.Reply(true, nil)
			if err := connect(); err != nil {
				_ = ch.Close()
				return
			}
			out, err := session.CombinedOutput(payload.Command)
			_, _ = ch.Write(out)
			if err != nil {
				sendExit(ch, 1)
			} else {
				sendExit(ch, 0)
			}
			_ = ch.Close()
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}
