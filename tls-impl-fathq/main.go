package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"p1/tlsimpl/hedge"
)

const groupX25519MLKEM768 = 4588

// selfSignedEd25519 returns a certificate with a classical (Ed25519) key.
func selfSignedEd25519() (tls.Certificate, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "p1.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"p1.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, priv
}

type runResult struct {
	Mode            string `json:"mode"`
	Bits            uint   `json:"bits"`
	Seed            uint64 `json:"seed"`
	CipherSuite     string `json:"cipher_suite"`
	Group           string `json:"group"`
	ClientRandom    string `json:"client_random"`
	ClientKeyShare  string `json:"client_key_share"`
	ServerRandom    string `json:"server_random"`
	ServerKeyShare  string `json:"server_key_share"`
	Transcript      string `json:"transcript_ch_sh"`
	ClientHSSecret  string `json:"client_hs_traffic_secret_from_keylog"`
	SigKeySeed      string `json:"sig_key_seed_recovered_by_shor"`
	QSHState        string `json:"qsh_state_device_secret"`
	CounterBase     uint64 `json:"static_counter_base"`
	Epoch           int    `json:"qsh_epoch"`
	ReadSizes       []int  `json:"server_rand_read_sizes"`
	HandshakeOK     bool   `json:"handshake_ok"`
	SelfCheckSecret string `json:"self_check_secret"`
	// StateAfter is the hedge state at the end of the handshake (FATH-Q ratchets
	// inside Read, so it cannot be recomputed with Ratchet).
	StateAfter string `json:"state_after"`
}

// runHandshake performs one real TLS 1.3 handshake over an in-memory
// connection and records what a passive observer would see.
func runHandshake(mode hedge.Mode, bits uint, seed uint64, state []byte) runResult {
	cert, sigKey := selfSignedEd25519()
	return runHandshakeWith(mode, bits, seed, state, 0, cert, sigKey)
}

// runHandshakeWith lets a sequence of handshakes share a key and hedge state.
func runHandshakeWith(mode hedge.Mode, bits uint, seed uint64, state []byte, counter uint64, cert tls.Certificate, sigKey ed25519.PrivateKey) runResult {

	var reader *hedge.Reader
	if mode != hedge.ModeHonest {
		reader = &hedge.Reader{Mode: mode, OS: hedge.NewWeakStream(seed, bits), SigKey: sigKey, State: state, Counter: counter}
	} else {
		reader = &hedge.Reader{Mode: hedge.ModeHonest, OS: rand.Reader}
	}

	keylog := &bytes.Buffer{}
	serverCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Rand:             reader,
		KeyLogWriter:     keylog,
		// tickets off: otherwise Go draws two ticket keys from Config.Rand
		SessionTicketsDisabled: true,
	}
	clientCfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		ServerName:         "p1.example",
	}

	c0, s0 := net.Pipe()
	rec := &recordingConn{Conn: c0}
	done := make(chan error, 1)
	go func() {
		sc := tls.Server(s0, serverCfg)
		if err := sc.Handshake(); err != nil {
			done <- err
			return
		}
		sc.Write([]byte("ok"))
		done <- nil
	}()
	cc := tls.Client(rec, clientCfg)
	must(cc.Handshake())
	buf := make([]byte, 2)
	cc.Read(buf)
	must(<-done)

	st := cc.ConnectionState()
	if st.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		panic("harness: unexpected cipher suite, the key schedule check assumes SHA-256")
	}
	if st.CurveID != tls.X25519MLKEM768 {
		panic("harness: unexpected group")
	}

	chBody, chFull, err := firstHandshakeMessage(rec.Out, 0x01)
	must(err)
	shBody, shFull, err := firstHandshakeMessage(rec.In, 0x02)
	must(err)
	ch, err := parseClientHello(chBody, groupX25519MLKEM768)
	must(err)
	sh, err := parseServerHello(shBody, groupX25519MLKEM768)
	must(err)

	var secret string
	for _, line := range strings.Split(keylog.String(), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "CLIENT_HANDSHAKE_TRAFFIC_SECRET" {
			secret = f[2]
		}
	}
	if secret == "" {
		panic("harness: no client handshake traffic secret in the key log")
	}

	res := runResult{
		Mode: mode.String(), Bits: bits, Seed: seed,
		CipherSuite: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768", CounterBase: counter,
		ClientRandom: hex.EncodeToString(ch.Random), ClientKeyShare: hex.EncodeToString(ch.KeyShare),
		ServerRandom: hex.EncodeToString(sh.Random), ServerKeyShare: hex.EncodeToString(sh.KeyShare),
		Transcript:     hex.EncodeToString(append(append([]byte(nil), chFull...), shFull...)),
		ClientHSSecret: secret,
		ReadSizes:      reader.Log,
		HandshakeOK:    true,
	}
	if mode == hedge.ModeRFC8937 {
		res.SigKeySeed = hex.EncodeToString(sigKey.Seed())
	}
	if mode == hedge.ModeQSH || mode == hedge.ModeStatic {
		res.QSHState = hex.EncodeToString(state)
	}
	if mode == hedge.ModeFATHQ {
		res.QSHState = hex.EncodeToString(state)
		res.StateAfter = hex.EncodeToString(reader.State)
	}
	return res
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: tlsimpl run|attack|forward|bench|bench2 ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		cmdRun(os.Args[2:])
	case "attack":
		cmdAttack(os.Args[2:])
	case "bench":
		cmdBench(os.Args[2:])
	case "bench2":
		cmdBench2(os.Args[2:])
	case "forward":
		cmdForward(os.Args[2:])
	default:
		fmt.Println("unknown command")
		os.Exit(2)
	}
}

func writeJSON(path string, v any) {
	b, err := json.MarshalIndent(v, "", " ")
	must(err)
	must(os.WriteFile(path, append(b, '\n'), 0o644))
	fmt.Println("wrote", path)
}
