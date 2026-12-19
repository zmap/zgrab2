package ipp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zmap/zgrab2"
	"github.com/zmap/zgrab2/lib/http"
)

// TestGrabPreservesSendStatus checks that Grab keeps the status sendIPPRequest detected
// (here, a dial failure) rather than replacing it with SCAN_UNKNOWN_ERROR.
func TestGrabPreservesSendStatus(t *testing.T) {
	dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("i/o timeout")}
	client := http.MakeNewClient()
	client.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, dialErr
		},
	}
	s := &scan{
		client: client,
		url:    getHTTPURL(false, "192.0.2.1", 631, "/ipp"),
	}
	scanner := &Scanner{config: &Flags{}}

	err := scanner.Grab(s, &zgrab2.ScanTarget{IP: net.ParseIP("192.0.2.1"), Port: 631}, &Versions[0])
	if err == nil {
		t.Fatal("Grab returned nil error for a failed dial")
	}
	if err.Status != zgrab2.SCAN_CONNECTION_TIMEOUT {
		t.Errorf("Grab status = %q, want %q", err.Status, zgrab2.SCAN_CONNECTION_TIMEOUT)
	}
	var gotOpErr *net.OpError
	if !errors.As(err, &gotOpErr) {
		t.Errorf("Grab error does not wrap the dial *net.OpError: %v", err)
	}
}

// TestGrabBodyReadErrorStatus checks that a connection reset while reading the response body is
// reported with the detected network status rather than SCAN_UNKNOWN_ERROR.
func TestGrabBodyReadErrorStatus(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: 1000\r\n\r\npartial"))
		time.Sleep(100 * time.Millisecond)
		_ = c.(*net.TCPConn).SetLinger(0)
	}()

	addr := ln.Addr().(*net.TCPAddr)
	s := &scan{
		client: http.MakeNewClient(),
		url:    getHTTPURL(false, addr.IP.String(), uint16(addr.Port), "/ipp"),
	}
	scanner := &Scanner{config: &Flags{MaxSize: 256}}

	scanErr := scanner.Grab(s, &zgrab2.ScanTarget{IP: addr.IP, Port: uint(addr.Port)}, &Versions[0])
	if scanErr == nil {
		t.Fatal("Grab returned nil error for a reset during the body read")
	}
	if scanErr.Status != zgrab2.SCAN_IO_TIMEOUT {
		t.Errorf("Grab status = %q, want %q (err: %v)", scanErr.Status, zgrab2.SCAN_IO_TIMEOUT, scanErr)
	}
	var opErr *net.OpError
	if !errors.As(scanErr, &opErr) {
		t.Errorf("Grab error does not wrap the read *net.OpError: %v", scanErr)
	}
}
