package wire

// Elligator 2 encoding of the per-circuit X25519 ephemeral keys, so the key on the wire is 32 bytes that look
// uniformly random (a raw X25519 key does not: its top bit is always 0 and only ~half of all values are
// valid curve points).
//
// Sources: Bernstein, Hamburg, Krasnova, Lange, "Elligator: Elliptic-curve points indistinguishable from
// uniform random strings", CCS 2013, §5 (the map and its inverse); Loup Vaillant's Monocypher notes on
// "dirty" keys (adding a random low-order point so encoded keys are not all in the prime-order subgroup).
// The direct map is gitlab.com/yawning/edwards25519-extra/elligator2 (BSD-3); field and point arithmetic is
// filippo.io/edwards25519 (BSD-3). The inverse map and the key generation below are our own code.

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"math/big"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
	"gitlab.com/yawning/edwards25519-extra/elligator2"
)

var (
	feA   = feFromUint(486662)
	feTwo = feFromUint(2)
	// torsion[i] = i·T for a point T of order 8, i = 0..7.
	torsion [8]*edwards25519.Point
)

func feFromUint(x uint64) *field.Element {
	var b [32]byte
	for i := 0; x > 0; i++ {
		b[i] = byte(x)
		x >>= 8
	}
	fe, _ := new(field.Element).SetBytes(b[:])
	return fe
}

func init() {
	// The torsion part of any point Q is Q - [8^-1 mod l]·[8]Q. Find one of order 8.
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	inv8 := new(big.Int).ModInverse(big.NewInt(8), l).Bytes()
	var le [32]byte
	for i, b := range inv8 {
		le[len(inv8)-1-i] = b
	}
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(le[:])
	if err != nil {
		panic(err)
	}
	id := edwards25519.NewIdentityPoint()
	for i := 0; ; i++ {
		h := sha256.Sum256([]byte{byte(i), 'v', 'p'})
		q, err := new(edwards25519.Point).SetBytes(h[:])
		if err != nil {
			continue
		}
		t := new(edwards25519.Point).Subtract(q, new(edwards25519.Point).ScalarMult(s, new(edwards25519.Point).MultByCofactor(q)))
		t4 := new(edwards25519.Point).Add(t, t)
		t4.Add(t4, t4)
		if t4.Equal(id) == 1 {
			continue // order 1, 2 or 4
		}
		torsion[0] = edwards25519.NewIdentityPoint()
		for j := 1; j < 8; j++ {
			torsion[j] = new(edwards25519.Point).Add(torsion[j-1], t)
		}
		return
	}
}

// newEphemeral returns an X25519 private key and the Elligator 2 representative of its (dirty) public key.
// About half of all keys have no representative; it retries.
func newEphemeral() (*ecdh.PrivateKey, [32]byte, error) {
	for {
		var seed [33]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, [32]byte{}, err
		}
		tweak := seed[32]
		s, _ := new(edwards25519.Scalar).SetBytesWithClamping(seed[:32])
		p := new(edwards25519.Point).ScalarBaseMult(s)
		p.Add(p, torsion[tweak&7]) // vanishes in X25519: the peer's scalar is a multiple of 8
		if rep, ok := representative(montgomeryU(p), tweak); ok {
			priv, err := ecdh.X25519().NewPrivateKey(seed[:32])
			return priv, rep, err
		}
	}
}

// montgomeryU maps an Edwards point to the Montgomery u = (1+y)/(1-y) = (Z+Y)/(Z-Y).
func montgomeryU(p *edwards25519.Point) *field.Element {
	_, y, z, _ := p.ExtendedCoordinates()
	num := new(field.Element).Add(z, y)
	den := new(field.Element).Subtract(z, y)
	return num.Multiply(num, den.Invert(den))
}

// representative is the Elligator 2 inverse map (non-square 2, as in the direct map). A point u has a
// representative when -2u(u+A) is a square. Then both r² = -(u+A)/(2u) and r² = -u/(2(u+A)) map back to u;
// tweak bit 3 picks one, r is taken in [0, (p-1)/2], and tweak bits 6-7 fill the two unused top bits.
func representative(u *field.Element, tweak byte) ([32]byte, bool) {
	var out [32]byte
	uA := new(field.Element).Add(u, feA)
	zero := new(field.Element).Zero()
	if u.Equal(zero) == 1 || uA.Equal(zero) == 1 {
		return out, false
	}
	num, den := new(field.Element).Negate(uA), new(field.Element).Multiply(feTwo, u)
	if tweak&8 != 0 {
		num.Negate(u)
		den.Multiply(feTwo, uA)
	}
	r, isSquare := new(field.Element).SqrtRatio(num, den)
	if isSquare == 0 {
		return out, false
	}
	if new(field.Element).Add(r, r).Bytes()[0]&1 == 1 { // r > (p-1)/2
		r.Negate(r)
	}
	copy(out[:], r.Bytes())
	out[31] |= tweak & 0xc0
	return out, true
}

// publicFromRepresentative is the direct map: 32 wire bytes to an X25519 public key.
func publicFromRepresentative(rep []byte) (*ecdh.PublicKey, error) {
	var b [32]byte
	copy(b[:], rep)
	b[31] &= 0x3f
	r, err := new(field.Element).SetBytes(b[:])
	if err != nil {
		return nil, err
	}
	u, _ := elligator2.MontgomeryFlavor(r)
	return ecdh.X25519().NewPublicKey(u.Bytes())
}
