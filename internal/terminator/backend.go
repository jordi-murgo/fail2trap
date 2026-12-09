package terminator

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Backend describes the honeypot engine this terminator forwards sessions to.
// It is deliberately a separate SSH endpoint: the terminator authenticates the
// attacker locally (capturing credentials) and then opens a fresh SSH session
// to the engine. The engine never sees the real host key.
type Backend struct {
	Addr     string
	User     string
	Password string
	Timeout  time.Duration
	// ProxyProtocol prepends a PROXY v1 header (the real attacker address) to
	// the backend connection. Cowrie can be configured with a haproxy-prefixed
	// endpoint to use it and keep the real source IP in its logs.
	ProxyProtocol bool
}

// LoginCredential is a username/password pair allowed to authenticate.
type LoginCredential struct {
	User     string
	Password string
}

func (b Backend) clientConfig(user string) *ssh.ClientConfig {
	user = sanitizeUser(user)
	password := b.Password
	if password == "" {
		password = "fail2trap"
	}
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // honeypot engine has its own key
		Timeout:         timeout,
	}
}

// Connect opens a session to the honeypot engine. remoteAddr is the attacker's
// address as seen by the frontend and localAddr is the frontend's; they are
// used for the PROXY v1 header when ProxyProtocol is enabled.
func (b Backend) Connect(user string, remoteAddr, localAddr net.Addr) (*ssh.Client, error) {
	if b.Addr == "" {
		return nil, fmt.Errorf("backend address is empty")
	}
	cfg := b.clientConfig(user)
	conn, err := net.DialTimeout("tcp", b.Addr, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	if b.ProxyProtocol {
		conn = &proxyConn{
			Conn:   conn,
			prefix: []byte(proxyV1Header(remoteAddr, localAddr)),
		}
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, b.Addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

// DialTCP is used by tests/tools to check the engine is reachable.
func (b Backend) DialTCP() (net.Conn, error) {
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return net.DialTimeout("tcp", b.Addr, timeout)
}

func sanitizeUser(user string) string {
	user = strings.TrimSpace(user)
	if user == "" {
		return "root"
	}
	return user
}

// proxyConn writes a fixed prefix (a PROXY v1 header) before the first payload
// bytes, then behaves like the wrapped connection.
type proxyConn struct {
	net.Conn
	prefix []byte
	once   sync.Once
	err    error
}

func (p *proxyConn) Write(b []byte) (int, error) {
	p.once.Do(func() {
		p.err = writeAll(p.Conn, p.prefix)
	})
	if p.err != nil {
		return 0, p.err
	}
	return p.Conn.Write(b)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func proxyV1Header(remote, local net.Addr) string {
	srcIP, srcPort := splitAddr(remote)
	dstIP, dstPort := splitAddr(local)
	family := "TCP4"
	if strings.Contains(srcIP, ":") {
		family = "TCP6"
	}
	return fmt.Sprintf("PROXY %s %s %s %d %d\r\n", family, srcIP, dstIP, srcPort, dstPort)
}

func splitAddr(addr net.Addr) (string, int) {
	if addr == nil {
		return "0.0.0.0", 0
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), 0
	}
	n := 0
	_, _ = fmt.Sscanf(port, "%d", &n)
	return host, n
}
