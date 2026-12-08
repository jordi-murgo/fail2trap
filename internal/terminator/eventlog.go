// Package terminator implements a memory-safe SSH transport terminator: it
// completes the SSH key exchange with the real host key (via an ssh-agent) and
// accepts any authentication, so a redirected attacker sees exactly the host
// they already connected to. It never executes anything; it only logs.
package terminator

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// EventLogger writes one compact JSON object per line (JSONL).
type EventLogger struct {
	mu sync.Mutex
	w  io.Writer
}

func NewEventLogger(w io.Writer) *EventLogger { return &EventLogger{w: w} }

// Emit writes a single JSONL record. Fields are merged into a record that also
// carries a UTC timestamp and the event name.
func (l *EventLogger) Emit(event string, fields map[string]any) {
	rec := make(map[string]any, len(fields)+2)
	rec["ts"] = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	rec["event"] = event
	for k, v := range fields {
		rec[k] = v
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(b)
	_, _ = l.w.Write([]byte("\n"))
}
