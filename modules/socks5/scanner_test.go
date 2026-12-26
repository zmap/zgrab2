package socks5

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/zmap/zgrab2"
)

func startByteByByteServer(t *testing.T, onConn func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		onConn(conn)
	}()
	return ln.Addr().String()
}

func writeOneByteAtATime(c net.Conn, data []byte) {
	for _, b := range data {
		_, _ = c.Write([]byte{b})
		time.Sleep(time.Millisecond)
	}
}

func TestPerformHandshakeAndConnectionFragmented(t *testing.T) {
	addr := startByteByByteServer(t, func(c net.Conn) {
		buf := make([]byte, 3)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		writeOneByteAtATime(c, []byte{0x05, 0x00})

		req := make([]byte, 10)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		writeOneByteAtATime(c, []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38})
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	sc := Connection{conn: conn}
	haveAuth, err := sc.PerformHandshake()
	if err != nil || haveAuth {
		t.Fatalf("PerformHandshake() = (%v, %v), want (false, nil)", haveAuth, err)
	}
	if err := sc.PerformConnectionRequest(); err != nil {
		t.Fatalf("PerformConnectionRequest() unexpected err: %v", err)
	}
	if got := sc.results.ConnectionResponseExplanation["Bound Address"]; got != "127.0.0.1" {
		t.Fatalf("Bound Address = %q, want 127.0.0.1", got)
	}
	if got := sc.results.ConnectionResponseExplanation["Bound Port"]; got != "1080" {
		t.Fatalf("Bound Port = %q, want 1080", got)
	}
}

func TestPerformHandshakeTruncatedEOF(t *testing.T) {
	addr := startByteByByteServer(t, func(c net.Conn) {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte{0x05})
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	sc := Connection{conn: conn}
	if _, err := sc.PerformHandshake(); err == nil {
		t.Fatal("PerformHandshake() succeeded on truncated 1-byte reply, want error")
	}
}

func TestPerformHandshakeRejectsNonSOCKS5Banner(t *testing.T) {
	banners := []string{
		"SSH-2.0-OpenSSH_9.0\r\n",
		"HTTP/1.1 400 Bad Request\r\n",
	}
	for _, banner := range banners {
		t.Run(banner[:4], func(t *testing.T) {
			addr := startByteByByteServer(t, func(c net.Conn) {
				buf := make([]byte, 3)
				_, _ = io.ReadFull(c, buf)
				_, _ = c.Write([]byte(banner))
			})

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = conn.Close() }()

			sc := Connection{conn: conn}
			haveAuth, err := sc.PerformHandshake()
			if err == nil || haveAuth {
				t.Fatalf("PerformHandshake() = (%v, %v), want (false, err)", haveAuth, err)
			}
		})
	}
}

func TestScanAuthRequiredStillSucceeds(t *testing.T) {
	addr := startByteByByteServer(t, func(c net.Conn) {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte{0x05, 0xFF})
	})
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("atoi port: %v", err)
	}

	var scanner Scanner
	if err := scanner.Init(&Flags{BaseFlags: zgrab2.BaseFlags{Port: uint(port)}}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	dg, err := scanner.GetDialerGroupConfig().GetDefaultDialerGroupFromConfig()
	if err != nil {
		t.Fatalf("GetDefaultDialerGroupFromConfig: %v", err)
	}
	status, res, err := scanner.Scan(context.Background(), dg, &zgrab2.ScanTarget{IP: net.ParseIP(host), Port: uint(port)})
	if err != nil {
		t.Fatalf("Scan() unexpected err: %v", err)
	}
	if status != zgrab2.SCAN_SUCCESS {
		t.Fatalf("Scan() status = %v, want %v", status, zgrab2.SCAN_SUCCESS)
	}
	sr, ok := res.(*ScanResults)
	if !ok || sr.MethodSelection != "05ff" {
		t.Fatalf("Scan() results = %#v, want MethodSelection=05ff", res)
	}
}

func TestPerformConnectionRequestAddressTypesAndErrors(t *testing.T) {
	domain := "example.com"
	domainReply := append([]byte{0x05, 0x00, 0x00, 0x03, byte(len(domain))}, []byte(domain)...)
	domainReply = append(domainReply, 0x01, 0xBB) // port 443

	ipv6IP := net.ParseIP("2001:db8::1").To16()
	ipv6Reply := append([]byte{0x05, 0x00, 0x00, 0x04}, ipv6IP...)
	ipv6Reply = append(ipv6Reply, 0x1F, 0x90) // port 8080

	cases := []struct {
		name     string
		reply    []byte
		wantErr  bool
		wantAddr string
		wantPort string
	}{
		{
			name:     "ipv4",
			reply:    []byte{0x05, 0x00, 0x00, 0x01, 192, 0, 2, 10, 0x00, 0x50},
			wantAddr: "192.0.2.10",
			wantPort: "80",
		},
		{
			name:     "domain",
			reply:    domainReply,
			wantAddr: "example.com",
			wantPort: "443",
		},
		{
			name:     "ipv6",
			reply:    ipv6Reply,
			wantAddr: "2001:db8::1",
			wantPort: "8080",
		},
		{
			name:    "unknown_atyp",
			reply:   []byte{0x05, 0x00, 0x00, 0x09},
			wantErr: true,
		},
		{
			name:    "bad_version",
			reply:   []byte{0x04, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startByteByByteServer(t, func(c net.Conn) {
				req := make([]byte, 10)
				_, _ = io.ReadFull(c, req)
				_, _ = c.Write(tc.reply)
			})
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = conn.Close() }()

			sc := Connection{conn: conn}
			err = sc.PerformConnectionRequest()
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := sc.results.ConnectionResponse; got != hex.EncodeToString(tc.reply) {
				t.Fatalf("ConnectionResponse = %q, want %q", got, hex.EncodeToString(tc.reply))
			}
			if got := sc.results.ConnectionResponseExplanation["Bound Address"]; got != tc.wantAddr {
				t.Fatalf("Bound Address = %q, want %q", got, tc.wantAddr)
			}
			if got := sc.results.ConnectionResponseExplanation["Bound Port"]; got != tc.wantPort {
				t.Fatalf("Bound Port = %q, want %q", got, tc.wantPort)
			}
		})
	}
}
