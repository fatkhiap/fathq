package main

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
)

// recordingConn records every byte that crosses one side of a connection, the
// way a passive network observer would see it.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	In  []byte // bytes this side received
	Out []byte // bytes this side sent
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.In = append(c.In, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.Out = append(c.Out, p...)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// firstHandshakeMessage returns the first handshake message body and the full
// message with its header (what the transcript hash takes).
func firstHandshakeMessage(stream []byte, want byte) (body, full []byte, err error) {
	// TLS record layer: type(1) legacy_version(2) length(2) fragment.
	var hs []byte
	rest := stream
	for len(rest) >= 5 {
		typ := rest[0]
		n := int(binary.BigEndian.Uint16(rest[3:5]))
		if len(rest) < 5+n {
			break
		}
		if typ == 0x16 { // handshake
			hs = append(hs, rest[5:5+n]...)
			if len(hs) >= 4 {
				l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if len(hs) >= 4+l {
					if hs[0] != want {
						return nil, nil, errors.New("transcript: unexpected handshake type")
					}
					return hs[4 : 4+l], hs[:4+l], nil
				}
			}
		}
		rest = rest[5+n:]
	}
	return nil, nil, errors.New("transcript: handshake message not found")
}

// helloParts holds the public fields an observer reads out of a hello message.
type helloParts struct {
	Random   []byte
	KeyShare []byte // the entry whose group is X25519MLKEM768
}

func readUint8Vec(b []byte) (v, rest []byte, ok bool) {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil, nil, false
	}
	return b[1 : 1+int(b[0])], b[1+int(b[0]):], true
}

func readUint16Vec(b []byte) (v, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, nil, false
	}
	return b[2 : 2+n], b[2+n:], true
}

// parseClientHello reads the client random and the hybrid key share out of a
// ClientHello body.
func parseClientHello(body []byte, group uint16) (helloParts, error) {
	var h helloParts
	if len(body) < 2+32 {
		return h, errors.New("transcript: short ClientHello")
	}
	b := body[2:] // legacy_version
	h.Random = append([]byte(nil), b[:32]...)
	b = b[32:]
	_, b, ok := readUint8Vec(b) // legacy_session_id
	if !ok {
		return h, errors.New("transcript: bad session id")
	}
	_, b, ok = readUint16Vec(b) // cipher_suites
	if !ok {
		return h, errors.New("transcript: bad cipher suites")
	}
	_, b, ok = readUint8Vec(b) // legacy_compression_methods
	if !ok {
		return h, errors.New("transcript: bad compression methods")
	}
	exts, _, ok := readUint16Vec(b)
	if !ok {
		return h, errors.New("transcript: bad extensions")
	}
	ks, err := findKeyShare(exts, group, true)
	if err != nil {
		return h, err
	}
	h.KeyShare = ks
	return h, nil
}

// parseServerHello reads the server random and the hybrid key share out of a
// ServerHello body.
func parseServerHello(body []byte, group uint16) (helloParts, error) {
	var h helloParts
	if len(body) < 2+32 {
		return h, errors.New("transcript: short ServerHello")
	}
	b := body[2:]
	h.Random = append([]byte(nil), b[:32]...)
	b = b[32:]
	_, b, ok := readUint8Vec(b) // legacy_session_id_echo
	if !ok {
		return h, errors.New("transcript: bad session id echo")
	}
	if len(b) < 3 {
		return h, errors.New("transcript: short ServerHello tail")
	}
	b = b[3:] // cipher_suite(2) legacy_compression_method(1)
	exts, _, ok := readUint16Vec(b)
	if !ok {
		return h, errors.New("transcript: bad extensions")
	}
	ks, err := findKeyShare(exts, group, false)
	if err != nil {
		return h, err
	}
	h.KeyShare = ks
	return h, nil
}

// findKeyShare walks the extension list and returns the key share entry whose
// group matches. A ClientHello carries a list of entries, a ServerHello one.
func findKeyShare(exts []byte, group uint16, list bool) ([]byte, error) {
	for len(exts) >= 4 {
		typ := binary.BigEndian.Uint16(exts)
		n := int(binary.BigEndian.Uint16(exts[2:4]))
		if len(exts) < 4+n {
			return nil, errors.New("transcript: truncated extension")
		}
		data := exts[4 : 4+n]
		if typ == 51 { // key_share
			if list {
				entries, _, ok := readUint16Vec(data)
				if !ok {
					return nil, errors.New("transcript: bad key share list")
				}
				data = entries
			}
			for len(data) >= 4 {
				g := binary.BigEndian.Uint16(data)
				l := int(binary.BigEndian.Uint16(data[2:4]))
				if len(data) < 4+l {
					return nil, errors.New("transcript: truncated key share entry")
				}
				if g == group {
					return append([]byte(nil), data[4:4+l]...), nil
				}
				data = data[4+l:]
			}
			return nil, errors.New("transcript: group not offered")
		}
		exts = exts[4+n:]
	}
	return nil, errors.New("transcript: key_share extension not found")
}
