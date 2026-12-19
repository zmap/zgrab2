package http2_test

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/zmap/zcrypto/tls"

	"github.com/zmap/zgrab2/lib/http"
	"github.com/zmap/zgrab2/lib/http/httptest"
	"github.com/zmap/zgrab2/lib/http2"
	"github.com/zmap/zgrab2/lib/http2/h2c"
)

// TestTransportRawHeaderBufferH2C checks that Transport.RawHeaderBuffer fills
// Response.HeadersRaw over cleartext HTTP/2 with prior knowledge (issue #777).
func TestTransportRawHeaderBufferH2C(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Second", "b")
		w.WriteHeader(http.StatusTeapot)
	})
	ts := httptest.NewServer(h2c.NewHandler(handler, &http2.Server{}))
	defer ts.Close()

	for _, raw := range []bool{false, true} {
		tr := &http2.Transport{
			AllowHTTP:       true,
			RawHeaderBuffer: raw,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}
		res, err := (&http.Client{Transport: tr}).Get(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		tr.CloseIdleConnections()
		if res.ProtoMajor != 2 {
			t.Fatalf("got %s, want HTTP/2", res.Proto)
		}

		got := string(res.HeadersRaw)
		if !raw {
			if got != "" {
				t.Errorf("HeadersRaw set without RawHeaderBuffer: %q", got)
			}
			continue
		}
		if !strings.HasPrefix(got, ":status: 418\r\n") || !strings.Contains(got, "x-second: b\r\n") || !strings.HasSuffix(got, "\r\n\r\n") {
			t.Errorf("unexpected HeadersRaw: %q", got)
		}
	}
}
