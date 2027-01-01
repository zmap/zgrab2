package ntp

import "testing"

func TestNTPHeaderFirstByte(t *testing.T) {
	for version := uint8(1); version <= 4; version++ {
		header := NTPHeader{LeapIndicator: 3, Version: version, Mode: Client}
		buf, err := header.Encode()
		if err != nil {
			t.Fatal(err)
		}
		// RFC 5905, section 7.3: 2 bits of leap indicator, 3 of version, 3 of mode
		if want := 0xC0 | version<<3 | 3; buf[0] != want {
			t.Errorf("version %d: first byte is %#x, want %#x", version, buf[0], want)
		}
		decoded, err := decodeNTPHeader(buf)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Version != version || decoded.Mode != Client {
			t.Errorf("decoded version %d and mode %d, want %d and %d", decoded.Version, decoded.Mode, version, Client)
		}
	}
}

func TestPrivatePacketHeaderRoundTrip(t *testing.T) {
	header := PrivatePacketHeader{Version: 2, Mode: 7, NumItems: 0x123, ItemSize: 0x148}
	buf, err := header.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodePrivatePacketHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if *decoded != header {
		t.Errorf("got %+v, want %+v", *decoded, header)
	}
}
