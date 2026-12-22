package wire

import (
	"crypto/ecdh"
	"crypto/rand"
	"math"
	"testing"
)

// The representative maps back to a key that gives the same X25519 secret as the private key.
func TestElligatorRoundTrip(t *testing.T) {
	hop, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for i := 0; i < 200; i++ {
		priv, rep, err := newEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := publicFromRepresentative(rep[:])
		if err != nil {
			t.Fatal(err)
		}
		a, err1 := priv.ECDH(hop.PublicKey())
		b, err2 := hop.ECDH(pub)
		if err1 != nil || err2 != nil || string(a) != string(b) {
			t.Fatalf("key %d: shared secrets differ (%v %v)", i, err1, err2)
		}
	}
}

// Byte values and every bit of the representatives look uniform (chi-square over byte values, bit counts).
func TestElligatorLooksUniform(t *testing.T) {
	const n = 4000
	var hist [256]int
	var bits [256]int
	for i := 0; i < n; i++ {
		_, rep, _ := newEphemeral()
		for j, b := range rep {
			hist[b]++
			for k := 0; k < 8; k++ {
				if b>>k&1 == 1 {
					bits[j*8+k]++
				}
			}
		}
	}
	exp := float64(n*32) / 256
	chi := 0.0
	for _, c := range hist {
		chi += (float64(c) - exp) * (float64(c) - exp) / exp
	}
	if chi > 340 { // 255 degrees of freedom: p < 0.0003
		t.Fatalf("byte histogram chi2 = %.0f", chi)
	}
	sd := math.Sqrt(n * 0.25)
	for i, c := range bits {
		if math.Abs(float64(c)-n/2) > 5*sd {
			t.Fatalf("bit %d set %d/%d times", i, c, n)
		}
	}
}

// A raw X25519 key would fail this: its top bit is always 0.
func TestRawKeyWouldBeDistinguishable(t *testing.T) {
	top := 0
	for i := 0; i < 200; i++ {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		top += int(k.PublicKey().Bytes()[31] >> 7)
	}
	if top != 0 {
		t.Skip("raw keys had the top bit set: the premise of the encoding changed")
	}
}
