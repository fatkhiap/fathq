package main

import (
	"crypto/sha3"
	"testing"
)

var keyShare = make([]byte, 1216)
var pbSink []byte

func BenchmarkPeerBindKeyShare(b *testing.B) {
	for i := 0; i < b.N; i++ {
		h := sha3.NewSHAKE256()
		h.Write(keyShare)
		out := make([]byte, 32)
		h.Read(out)
		pbSink = out
	}
}

func BenchmarkPeerBindClientRandom(b *testing.B) {
	cr := make([]byte, 32)
	for i := 0; i < b.N; i++ {
		h := sha3.NewSHAKE256()
		h.Write(cr)
		out := make([]byte, 32)
		h.Read(out)
		pbSink = out
	}
}
