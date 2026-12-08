package terminator

import (
	"fmt"
	"net"
	"strings"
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

// Connect opens a session to the honeypot engine.
func (b Backend) Connect(user string) (*ssh.Client, error) {
	if b.Addr == "" {
		return nil, fmt.Errorf("backend address is empty")
	}
	return ssh.Dial("tcp", b.Addr, b.clientConfig(user))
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
