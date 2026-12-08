package terminator

import (
	"io"
	"net"
	"testing"
)

func TestProxyConnWritesPrefixOnce(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	conn := &proxyConn{Conn: left, prefix: []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\n")}
	go func() {
		_, _ = conn.Write([]byte("hello"))
		_, _ = conn.Write([]byte(" world"))
	}()

	buf := make([]byte, 128)
	want := "PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\nhello"
	if _, err := io.ReadFull(right, buf[:len(want)]); err != nil {
		t.Fatal(err)
	}
	if string(buf[:len(want)]) != want {
		t.Fatalf("first read = %q, want %q", buf[:len(want)], want)
	}
	second := " world"
	if _, err := io.ReadFull(right, buf[:len(second)]); err != nil {
		t.Fatal(err)
	}
	if string(buf[:len(second)]) != second {
		t.Fatalf("second read = %q", buf[:len(second)])
	}
}

func TestProxyV1Header(t *testing.T) {
	header := proxyV1Header(
		&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 51234},
		&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 2222},
	)
	if header != "PROXY TCP4 203.0.113.9 10.0.0.1 51234 2222\r\n" {
		t.Fatalf("unexpected header %q", header)
	}
}
