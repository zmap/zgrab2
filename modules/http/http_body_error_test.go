package http

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/zmap/zgrab2"
	"github.com/zmap/zgrab2/lib/http"
)

// serveTruncatedBody accepts one connection, reads the request, sends response headers promising
// a 1000-byte body plus a few bytes of it, then calls finish (which stalls or resets the connection).
func serveTruncatedBody(t *testing.T, finish func(c *net.TCPConn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial"))
		finish(c.(*net.TCPConn))
	}()

	return "http://" + ln.Addr().String() + "/"
}

func grabWithClient(t *testing.T, url string, timeout time.Duration) *zgrab2.ScanError {
	t.Helper()
	client := http.MakeNewClient()
	client.Timeout = timeout
	s := &scan{
		scanner: &Scanner{config: &Flags{Method: "GET", MaxSize: 256}},
		client:  client,
		url:     url,
	}

	return s.Grab()
}

func TestGrabBodyReadError(t *testing.T) {
	tests := []struct {
		name   string
		finish func(c *net.TCPConn)
		want   zgrab2.ScanStatus
	}{
		{
			name: "stall",
			finish: func(c *net.TCPConn) {
				time.Sleep(2 * time.Second)
			},
			want: zgrab2.SCAN_IO_TIMEOUT,
		},
		{
			name: "reset",
			finish: func(c *net.TCPConn) {
				time.Sleep(100 * time.Millisecond)
				_ = c.SetLinger(0)
			},
			want: zgrab2.SCAN_IO_TIMEOUT,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := grabWithClient(t, serveTruncatedBody(t, tt.finish), 500*time.Millisecond)
			if err == nil {
				t.Fatal("Grab returned nil error for a truncated body")
			}
			t.Logf("err = %v (%T)", err.Err, err.Err)
			if err.Status != tt.want {
				t.Errorf("Grab status = %q, want %q", err.Status, tt.want)
			}
		})
	}
}
