package http_test

import (
	"io"
	"strings"
	"testing"

	. "github.com/zmap/zgrab2/lib/http"
)

// TestRawHeaderBuffer checks that Transport.RawHeaderBuffer fills
// Response.HeadersRaw for every protocol, including HTTP/2 (issue #777).
func TestRawHeaderBuffer(t *testing.T) {
	run(t, testRawHeaderBuffer, []testMode{http1Mode, https1Mode, http2Mode})
}

func testRawHeaderBuffer(t *testing.T, mode testMode) {
	cst := newClientServerTest(t, mode, HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Header().Add("X-Second", "b")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(StatusTeapot)
		io.WriteString(w, "body")
	}), func(tr *Transport) { tr.RawHeaderBuffer = true })

	res, err := cst.c.Get(cst.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatal(err)
	}

	raw := string(res.HeadersRaw)
	if raw == "" {
		t.Fatalf("HeadersRaw is empty for %s", res.Proto)
	}
	if !strings.HasSuffix(raw, "\r\n\r\n") {
		t.Errorf("HeadersRaw does not end with an empty line: %q", raw)
	}
	if strings.Contains(raw, "body") {
		t.Errorf("HeadersRaw includes the body: %q", raw)
	}

	var want []string
	if mode == http2Mode {
		// HTTP/2 has no status line and lowercases field names, so the
		// header block is rendered field by field in wire order.
		want = []string{":status: 418\r\n", "x-second: b\r\n", "set-cookie: a=1\r\n", "set-cookie: b=2\r\n"}
		if !strings.HasPrefix(raw, ":status: 418\r\n") {
			t.Errorf("HeadersRaw should start with the :status pseudo-header: %q", raw)
		}
	} else {
		want = []string{"HTTP/1.1 418 I'm a teapot\r\n", "X-Second: b\r\n", "Set-Cookie: a=1\r\n", "Set-Cookie: b=2\r\n"}
	}
	for _, w := range want {
		if !strings.Contains(raw, w) {
			t.Errorf("HeadersRaw missing %q: %q", w, raw)
		}
	}
	if strings.Index(raw, want[2]) > strings.Index(raw, want[3]) {
		t.Errorf("HeadersRaw reorders repeated fields: %q", raw)
	}
}

// TestRawHeaderBufferOff checks HeadersRaw stays empty when the option is off.
func TestRawHeaderBufferOff(t *testing.T) {
	run(t, func(t *testing.T, mode testMode) {
		cst := newClientServerTest(t, mode, HandlerFunc(func(w ResponseWriter, r *Request) {}))
		res, err := cst.c.Get(cst.ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if len(res.HeadersRaw) != 0 {
			t.Errorf("HeadersRaw set without RawHeaderBuffer: %q", res.HeadersRaw)
		}
	}, []testMode{http1Mode, http2Mode})
}
