package terminator

import (
	"bufio"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	maxInput = 16 * 1024 // cap a single command line
	prompt   = "$ "
)

// runShell emulates a minimal shell: it reads command lines, logs each one, and
// replies with a canned error. It never executes anything.
func (t *Terminator) runShell(src, user string, ch ssh.Channel) {
	writeLine(ch, prompt)
	reader := bufio.NewReaderSize(io.LimitReader(ch, 4*1024*1024), 4096)
	for {
		cmd, err := readCommand(reader)
		if err != nil {
			return
		}
		if cmd == "" {
			continue
		}
		t.cfg.Logger.Emit("command", map[string]any{
			"src_ip": src, "user": user, "command": cmd, "mode": "shell",
		})
		if cmd == "exit" || cmd == "logout" {
			sendExit(ch, 0)
			_ = ch.Close()
			return
		}
		writeLine(ch, "bash: "+cmd+": command not found")
		writeLine(ch, prompt)
	}
}

// readCommand reads one line terminated by \r or \n, tolerating both and empty
// lines. It caps the line at maxInput bytes.
func readCommand(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return strings.TrimSpace(b.String()), err
		}
		if c == '\r' || c == '\n' {
			if b.Len() == 0 {
				continue
			}
			return strings.TrimSpace(b.String()), nil
		}
		if b.Len() < maxInput {
			b.WriteByte(c)
		}
	}
}

func writeLine(w io.Writer, line string) {
	_, _ = io.WriteString(w, line+"\r\n")
}
