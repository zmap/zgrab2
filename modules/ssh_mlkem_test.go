package modules

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	upstream "golang.org/x/crypto/ssh"

	"github.com/zmap/zgrab2"
	"github.com/zmap/zgrab2/lib/ssh"
	"github.com/zmap/zgrab2/tools/keys"
)

func TestSSHUpstreamAlgorithmInterop(t *testing.T) {
	const hybridKex = "mlkem768x25519-sha256"
	const classicalKex = "curve25519-sha256"
	const group16Kex = "diffie-hellman-group16-sha512"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := upstream.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		clientKex  string
		serverKex  []string
		serverMAC  string
		verbose    bool
		extensions bool
		userauth   bool
		wantKex    string
	}{
		{name: "default-pq-only", serverKex: []string{hybridKex}, wantKex: hybridKex},
		{name: "explicit-pq", clientKex: hybridKex, serverKex: []string{hybridKex}, wantKex: hybridKex},
		{name: "verbose", serverKex: []string{hybridKex}, verbose: true, wantKex: hybridKex},
		{name: "extensions", serverKex: []string{hybridKex}, extensions: true, wantKex: hybridKex},
		{name: "userauth", serverKex: []string{hybridKex}, extensions: true, userauth: true, wantKex: hybridKex},
		{name: "classical-preferred", serverKex: []string{hybridKex, classicalKex}, wantKex: classicalKex},
		{name: "classical-only", serverKex: []string{classicalKex}, wantKex: classicalKex},
		{name: "sha512-only", serverKex: []string{classicalKex}, serverMAC: "hmac-sha2-512", extensions: true, userauth: true, wantKex: classicalKex},
		{name: "sha512-etm-only", serverKex: []string{classicalKex}, serverMAC: "hmac-sha2-512-etm@openssh.com", extensions: true, userauth: true, wantKex: classicalKex},
		{name: "group16-only", serverKex: []string{group16Kex}, serverMAC: "hmac-sha2-512", wantKex: group16Kex},
		{name: "group16-verbose", serverKex: []string{group16Kex}, serverMAC: "hmac-sha2-512-etm@openssh.com", verbose: true, extensions: true, wantKex: group16Kex},
		{name: "group16-explicit", clientKex: group16Kex, serverKex: []string{group16Kex}, wantKex: group16Kex},
		{name: "existing-kex-preferred", serverKex: []string{group16Kex, classicalKex}, wantKex: classicalKex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverDone := make(chan error, 1)
			go func() {
				socket, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverDone <- acceptErr
					return
				}
				defer socket.Close()
				if deadlineErr := socket.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
					serverDone <- deadlineErr
					return
				}
				config := &upstream.ServerConfig{
					Config:        upstream.Config{KeyExchanges: tt.serverKex},
					ServerVersion: testServerBanner,
					PasswordCallback: func(upstream.ConnMetadata, []byte) (*upstream.Permissions, error) {
						return nil, errors.New("authentication disabled")
					},
				}
				if tt.serverMAC != "" {
					config.Ciphers = []string{"aes256-ctr"}
					config.MACs = []string{tt.serverMAC}
				}
				config.AddHostKey(signer)
				conn, _, _, handshakeErr := upstream.NewServerConn(socket, config)
				if handshakeErr == nil {
					conn.Close()
					serverDone <- errors.New("scanner unexpectedly authenticated")
					return
				}
				// The scanner deliberately disconnects before authentication.
				if errors.Is(handshakeErr, io.EOF) {
					serverDone <- nil
					return
				}
				var authErr *upstream.ServerAuthError
				if tt.extensions && errors.As(handshakeErr, &authErr) {
					wantErrors := 0
					if tt.userauth {
						wantErrors = 1
					}
					if len(authErr.Errors) == wantErrors && (wantErrors == 0 || errors.Is(authErr.Errors[0], upstream.ErrNoAuth)) {
						serverDone <- nil
						return
					}
				}
				serverDone <- handshakeErr
			}()

			flags := &SSHFlags{
				BaseFlags:         zgrab2.BaseFlags{ConnectTimeout: 5 * time.Second, Verbose: tt.verbose},
				ClientID:          "SSH-2.0-Go",
				KexAlgorithms:     tt.clientKex,
				CollectExtensions: tt.extensions,
				CollectUserAuth:   tt.userauth,
			}
			scanner := new(SSHScanner)
			if initErr := scanner.Init(flags); initErr != nil {
				t.Fatal(initErr)
			}
			dialGroup := &zgrab2.DialerGroup{
				TransportAgnosticDialer: func(ctx context.Context, _ *zgrab2.ScanTarget) (net.Conn, error) {
					var dialer net.Dialer
					return dialer.DialContext(ctx, "tcp", listener.Addr().String())
				},
			}
			target := &zgrab2.ScanTarget{IP: net.ParseIP("127.0.0.1"), Port: 22}
			status, result, err := scanner.Scan(context.Background(), dialGroup, target)
			if err != nil || status != zgrab2.SCAN_SUCCESS {
				t.Fatalf("Scan = %s, %v", status, err)
			}
			if serverErr := <-serverDone; serverErr != nil {
				t.Fatal(serverErr)
			}
			log, ok := result.(*ssh.HandshakeLog)
			if !ok || log == nil {
				t.Fatalf("result = %T, want *ssh.HandshakeLog", result)
			}
			if log.ServerID == nil || log.ServerID.Raw != testServerBanner || log.ServerKex == nil || log.AlgorithmSelection == nil {
				t.Fatal("missing server identification or negotiation log")
			}
			if tt.extensions && len(log.Extensions["server-sig-algs"]) == 0 {
				t.Error("missing server-sig-algs extension")
			}
			if tt.userauth && !slices.Contains(log.UserAuth, "password") {
				t.Errorf("userauth = %v, want password", log.UserAuth)
			}

			data, err := json.Marshal(log)
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				AlgorithmSelection struct {
					Kex  string `json:"dh_kex_algorithm"`
					Read struct {
						Cipher string `json:"cipher"`
						MAC    string `json:"mac"`
					} `json:"server_to_client_alg_group"`
					Write struct {
						Cipher string `json:"cipher"`
						MAC    string `json:"mac"`
					} `json:"client_to_server_alg_group"`
				} `json:"algorithm_selection"`
				KeyExchange struct {
					DHParameters *keys.DHParams `json:"dh_params"`
					Parameters   *struct {
						ClientPublic []byte `json:"client_public"`
						ServerPublic []byte `json:"server_public"`
					} `json:"mlkem768x25519_sha256_params"`
					ServerHostKey struct {
						Raw         []byte `json:"raw"`
						Fingerprint string `json:"fingerprint_sha256"`
					} `json:"server_host_key"`
					ServerSignature struct {
						Raw []byte `json:"raw"`
						H   []byte `json:"h"`
					} `json:"server_signature"`
				} `json:"key_exchange"`
			}
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.AlgorithmSelection.Kex != tt.wantKex {
				t.Errorf("negotiated %q, want %q", decoded.AlgorithmSelection.Kex, tt.wantKex)
			}
			if tt.serverMAC != "" && (decoded.AlgorithmSelection.Read.MAC != tt.serverMAC ||
				decoded.AlgorithmSelection.Write.MAC != tt.serverMAC ||
				decoded.AlgorithmSelection.Read.Cipher != "aes256-ctr" ||
				decoded.AlgorithmSelection.Write.Cipher != "aes256-ctr") {
				t.Fatalf("incorrect cipher/MAC selection: %+v", decoded.AlgorithmSelection)
			}
			kex := decoded.KeyExchange
			if !bytes.Equal(kex.ServerHostKey.Raw, signer.PublicKey().Marshal()) || kex.ServerHostKey.Fingerprint == "" {
				t.Error("missing or incorrect server host key log")
			}
			wantHashLen := 32
			if tt.wantKex == group16Kex {
				wantHashLen = 64
				params := kex.DHParameters
				if params == nil || params.Prime == nil || params.Prime.BitLen() != 4096 ||
					params.Generator == nil || params.Generator.Int64() != 2 || params.ServerPublic == nil {
					t.Fatal("missing or incorrect group16 parameters")
				}
				if (params.ClientPublic != nil) != tt.verbose || (params.ClientPrivate != nil) != tt.verbose {
					t.Error("DH client parameters do not respect verbose mode")
				}
			}
			if len(kex.ServerSignature.Raw) == 0 || len(kex.ServerSignature.H) != wantHashLen {
				t.Error("missing server signature or exchange hash")
			}
			if tt.wantKex == hybridKex {
				if kex.Parameters == nil {
					t.Fatal("missing hybrid exchange parameters")
				}
				if len(kex.Parameters.ServerPublic) != mlkem.CiphertextSize768+32 {
					t.Errorf("server public length = %d", len(kex.Parameters.ServerPublic))
				}
				wantClientLen := 0
				if tt.verbose {
					wantClientLen = mlkem.EncapsulationKeySize768 + 32
				}
				if len(kex.Parameters.ClientPublic) != wantClientLen {
					t.Errorf("client public length = %d, want %d", len(kex.Parameters.ClientPublic), wantClientLen)
				}
			} else if kex.Parameters != nil {
				t.Error("classical exchange unexpectedly logged hybrid parameters")
			}
		})
	}
}

func TestSSHMLKEMConfiguration(t *testing.T) {
	config := new(ssh.ClientConfig)
	if err := config.SetKexAlgorithms(strings.Join(defaultKexAlgorithms, ",")); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(config.KeyExchanges, defaultKexAlgorithms) {
		t.Error("configured algorithms do not preserve scanner default preference")
	}
	config = new(ssh.ClientConfig)
	config.SetDefaults()
	if !slices.Contains(config.KeyExchanges, "mlkem768x25519-sha256") {
		t.Error("library defaults do not offer hybrid KEX")
	}
	if err := config.SetKexAlgorithms("mlkem768x25519-sha256"); err != nil {
		t.Fatal(err)
	}
	if err := config.SetKexAlgorithms("unsupported-kex"); err == nil {
		t.Error("unsupported KEX was accepted")
	}
}
