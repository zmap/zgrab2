// Package socks5 contains the zgrab2 Module implementation for SOCKS5.
package socks5

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/zmap/zgrab2"
)

// ScanResults is the output of the scan.
type ScanResults struct {
	Version                       string            `json:"version,omitempty"`
	MethodSelection               string            `json:"method_selection,omitempty"`
	ConnectionResponse            string            `json:"connection_response,omitempty"`
	ConnectionResponseExplanation map[string]string `json:"connection_response_explanation,omitempty"`
}

// Flags are the SOCKS5-specific command-line flags.
type Flags struct {
	zgrab2.BaseFlags
}

func NewModule() *zgrab2.TypedModule[Flags, Scanner, *Scanner] {
	return zgrab2.NewTypedModule[Flags, Scanner, *Scanner]("socks5", "Socket Secure Proxy (SOCKS5)", "Perform a SOCKS5 scan", 1080)
}

// Scanner implements the zgrab2.Scanner interface, and holds the state
// for a single scan.
type Scanner struct {
	zgrab2.BaseScanner
	config *Flags
}

// Connection holds the state for a single connection to the SOCKS5 server.
type Connection struct {
	config  *Flags
	results ScanResults
	conn    net.Conn
}

// Init initializes the Scanner instance with the flags from the command line.
func (scanner *Scanner) Init(flags zgrab2.ScanFlags) error {
	f, _ := flags.(*Flags)
	scanner.config = f
	scanner.SetBaseFlags(&f.BaseFlags)
	scanner.DialerGroupConfig = &zgrab2.DialerGroupConfig{
		TransportAgnosticDialerProtocol: zgrab2.TransportTCP,
		BaseFlags:                       &f.BaseFlags,
	}
	return nil
}

// readResponse reads a response from the SOCKS5 server.
func (conn *Connection) readResponse(expectedLength int) ([]byte, error) {
	resp := make([]byte, expectedLength)
	_, err := io.ReadFull(conn.conn, resp)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// sendCommand sends a command to the SOCKS5 server.
func (conn *Connection) sendCommand(cmd []byte) error {
	_, err := conn.conn.Write(cmd)
	return err
}

// explainResponse converts the raw response into a human-readable explanation.
func explainResponse(resp []byte) map[string]string {
	if len(resp) < 4 {
		return map[string]string{"error": "response too short"}
	}

	version := fmt.Sprintf("0x%02x (unknown)", resp[0])
	if resp[0] == 0x05 {
		version = "0x05 (SOCKS Version 5)"
	}

	explanation := map[string]string{
		"Version":      version,
		"Reply":        fmt.Sprintf("0x%02x (%s)", resp[1], getReplyDescription(resp[1])),
		"Reserved":     fmt.Sprintf("0x%02x", resp[2]),
		"Address Type": fmt.Sprintf("0x%02x (%s)", resp[3], getAddressTypeDescription(resp[3])),
	}

	switch resp[3] {
	case 0x01:
		if len(resp) < 10 {
			return map[string]string{"error": "response too short"}
		}
		explanation["Bound Address"] = net.IP(resp[4:8]).String()
		explanation["Bound Port"] = strconv.Itoa(int(resp[8])<<8 | int(resp[9]))
	case 0x03:
		if len(resp) < 5 {
			return map[string]string{"error": "response too short"}
		}
		domainLen := int(resp[4])
		if len(resp) < 5+domainLen+2 {
			return map[string]string{"error": "response too short"}
		}
		explanation["Bound Address"] = string(resp[5 : 5+domainLen])
		explanation["Bound Port"] = strconv.Itoa(int(resp[5+domainLen])<<8 | int(resp[5+domainLen+1]))
	case 0x04:
		if len(resp) < 22 {
			return map[string]string{"error": "response too short"}
		}
		explanation["Bound Address"] = net.IP(resp[4:20]).String()
		explanation["Bound Port"] = strconv.Itoa(int(resp[20])<<8 | int(resp[21]))
	}

	return explanation
}

func getReplyDescription(code byte) string {
	switch code {
	case 0x00:
		return "succeeded"
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unassigned"
	}
}

func getAddressTypeDescription(code byte) string {
	switch code {
	case 0x01:
		return "IPv4 address"
	case 0x03:
		return "Domain name"
	case 0x04:
		return "IPv6 address"
	default:
		return "unknown"
	}
}

// PerformHandshake performs the SOCKS5 handshake.
func (conn *Connection) PerformHandshake() (bool, error) {
	// Send version identifier/method selection message
	verMethodSel := []byte{0x05, 0x01, 0x00} // VER = 0x05, NMETHODS = 1, METHODS = 0x00 (NO AUTHENTICATION REQUIRED)
	err := conn.sendCommand(verMethodSel)
	if err != nil {
		return false, fmt.Errorf("error sending version identifier/method selection: %w", err)
	}
	conn.results.Version = "0x05"

	// Read method selection response
	methodSelResp, err := conn.readResponse(2)
	if err != nil {
		return false, fmt.Errorf("error reading method selection response: %w", err)
	}
	conn.results.MethodSelection = hex.EncodeToString(methodSelResp)

	if methodSelResp[0] != 0x05 {
		return false, fmt.Errorf("invalid SOCKS5 version in method selection: 0x%02x", methodSelResp[0])
	}

	if methodSelResp[1] == 0xFF {
		return true, errors.New("no acceptable authentication methods")
	}

	return false, nil
}

// PerformConnectionRequest sends a connection request to the SOCKS5 server.
func (conn *Connection) PerformConnectionRequest() error {
	// Send a connection request
	req := []byte{0x05, 0x01, 0x00, 0x01, 0xA6, 0x6F, 0x04, 0x64, 0x00, 0x50} // VER = 0x05, CMD = CONNECT, RSV = 0x00, ATYP = IPv4, DST.ADDR = 166.111.4.100, DST.PORT = 80
	err := conn.sendCommand(req)
	if err != nil {
		return fmt.Errorf("error sending connection request: %w", err)
	}

	// Read connection response header (VER, REP, RSV, ATYP)
	header, err := conn.readResponse(4)
	if err != nil {
		return fmt.Errorf("error reading connection response: %w", err)
	}
	if header[0] != 0x05 {
		conn.results.ConnectionResponse = hex.EncodeToString(header)
		conn.results.ConnectionResponseExplanation = explainResponse(header)
		return fmt.Errorf("invalid SOCKS5 version in connection response: 0x%02x", header[0])
	}

	var resp []byte
	switch header[3] {
	case 0x01:
		tail, err := conn.readResponse(6)
		if err != nil {
			return fmt.Errorf("error reading connection response: %w", err)
		}
		resp = append(header, tail...)
	case 0x03:
		lenBuf, err := conn.readResponse(1)
		if err != nil {
			return fmt.Errorf("error reading connection response: %w", err)
		}
		tail, err := conn.readResponse(int(lenBuf[0]) + 2)
		if err != nil {
			return fmt.Errorf("error reading connection response: %w", err)
		}
		resp = append(append(header, lenBuf...), tail...)
	case 0x04:
		tail, err := conn.readResponse(18)
		if err != nil {
			return fmt.Errorf("error reading connection response: %w", err)
		}
		resp = append(header, tail...)
	default:
		conn.results.ConnectionResponse = hex.EncodeToString(header)
		conn.results.ConnectionResponseExplanation = explainResponse(header)
		return fmt.Errorf("unsupported SOCKS5 address type: 0x%02x", header[3])
	}

	conn.results.ConnectionResponse = hex.EncodeToString(resp)
	conn.results.ConnectionResponseExplanation = explainResponse(resp)

	if resp[1] > 0x80 {
		return fmt.Errorf("connection request failed with response: %x", resp)
	}

	return nil
}

// Scan performs the configured scan on the SOCKS5 server.
func (scanner *Scanner) Scan(ctx context.Context, dialGroup *zgrab2.DialerGroup, target *zgrab2.ScanTarget) (zgrab2.ScanStatus, any, error) {
	var have_auth bool
	conn, err := dialGroup.Dial(ctx, target)
	if err != nil {
		return zgrab2.TryGetScanStatus(err), nil, fmt.Errorf("error opening connection to %s: %w", target.String(), err)
	}
	defer zgrab2.CloseConnAndHandleError(conn)

	results := ScanResults{}
	socks5Conn := Connection{conn: conn, config: scanner.config, results: results}

	have_auth, err = socks5Conn.PerformHandshake()
	if err != nil {
		if have_auth {
			return zgrab2.SCAN_SUCCESS, &socks5Conn.results, nil
		} else {
			return zgrab2.TryGetScanStatus(err), &socks5Conn.results, fmt.Errorf("error during handshake: %w", err)
		}
	}

	err = socks5Conn.PerformConnectionRequest()
	if err != nil {
		return zgrab2.TryGetScanStatus(err), &socks5Conn.results, fmt.Errorf("error during connection request: %w", err)
	}

	return zgrab2.SCAN_SUCCESS, &socks5Conn.results, nil
}
