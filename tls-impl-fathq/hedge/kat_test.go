package hedge

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// katFile is testdata/kat_fathq.json, written by fathq/kat_fathq.py.
type katFile struct {
	Dom  string `json:"dom"`
	NIST []struct {
		Key    string `json:"key"`
		X      string `json:"x"`
		Custom string `json:"custom"`
		MAC    string `json:"mac"`
	} `json:"nist_kmac256"`
	Root []struct {
		Seed, S0 string
	} `json:"root"`
	Fork []struct {
		S     string `json:"S"`
		ID    uint32 `json:"id"`
		SFork string `json:"S_fork"`
	} `json:"fork"`
	Session []struct {
		S     string `json:"S"`
		ROS   string `json:"r_os"`
		PB    string `json:"pb"`
		Coins string `json:"coins"`
		SNext string `json:"S_next"`
	} `json:"session"`
	Chain struct {
		Seed   string   `json:"seed"`
		PB     string   `json:"pb"`
		Trace  []string `json:"shake256_32_of_coins_per_session"`
		SFinal string   `json:"S_final"`
	} `json:"chain"`
}

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKATFATHQ checks the Go FATH-Q functions against the Python vectors.
func TestKATFATHQ(t *testing.T) {
	raw, err := os.ReadFile("testdata/kat_fathq.json")
	if err != nil {
		t.Fatal(err)
	}
	var k katFile
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	if k.Dom != XDom {
		t.Fatalf("domain %q, want %q", k.Dom, XDom)
	}
	for i, v := range k.NIST {
		got := KMAC256(unhex(t, v.Key), unhex(t, v.X), len(v.MAC)/2, []byte(v.Custom))
		if hex.EncodeToString(got) != v.MAC {
			t.Errorf("NIST KMAC256 sample %d: got %x", i+4, got)
		}
	}
	for _, v := range k.Root {
		if got := FATHQRoot(unhex(t, v.Seed)); !bytes.Equal(got, unhex(t, v.S0)) {
			t.Errorf("root seed=%s: got %x", v.Seed, got)
		}
	}
	for _, v := range k.Fork {
		if got := FATHQFork(unhex(t, v.S), v.ID); !bytes.Equal(got, unhex(t, v.SFork)) {
			t.Errorf("fork id=%d: got %x", v.ID, got)
		}
	}
	for _, v := range k.Session {
		c, n := FATHQSession(unhex(t, v.S), unhex(t, v.ROS), unhex(t, v.PB))
		if !bytes.Equal(c, unhex(t, v.Coins)) || !bytes.Equal(n, unhex(t, v.SNext)) {
			t.Errorf("session S=%s pb=%q: mismatch", v.S[:8], v.PB)
		}
	}
	S := FATHQRoot(unhex(t, k.Chain.Seed))
	pb := unhex(t, k.Chain.PB)
	for i, want := range k.Chain.Trace {
		var c []byte
		c, S = FATHQSession(S, make([]byte, 32), pb)
		h := sha3.NewSHAKE256()
		h.Write(c)
		d := make([]byte, 32)
		h.Read(d)
		if hex.EncodeToString(d) != want {
			t.Errorf("chain session %d: mismatch", i)
		}
	}
	if hex.EncodeToString(S) != k.Chain.SFinal {
		t.Errorf("chain final state: mismatch")
	}
	t.Logf("KAT FATH-Q: %d NIST KMAC256, %d root, %d fork, %d session, chain of %d: all match",
		len(k.NIST), len(k.Root), len(k.Fork), len(k.Session), len(k.Chain.Trace))
}
