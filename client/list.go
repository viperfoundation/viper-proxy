package client

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// List is a set of ingresses anyone may run, published by whoever holds the list key (bridge style).
// The client only needs the list key's public half; blocked entries are skipped at Dial.
type List struct {
	Version   int       `json:"version"`
	Expires   time.Time `json:"expires"`
	Ingresses []Ingress `json:"ingresses"`
}

type signedList struct {
	List json.RawMessage `json:"list"`
	Sig  []byte          `json:"sig"` // Ed25519 over "viper-proxy list v1\n" || list bytes
}

const listContext = "viper-proxy list v1\n"

func SignList(l List, priv ed25519.PrivateKey) ([]byte, error) {
	b, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedList{List: b, Sig: ed25519.Sign(priv, append([]byte(listContext), b...))})
}

// VerifyList checks the signature with the hex Ed25519 public key and refuses expired lists.
func VerifyList(b []byte, pubHex string, now time.Time) (*List, error) {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("viper-proxy: list key missing or not an Ed25519 public key")
	}
	var s signedList
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("viper-proxy: list: %w", err)
	}
	if !ed25519.Verify(pub, append([]byte(listContext), s.List...), s.Sig) {
		return nil, errors.New("viper-proxy: list signature is not valid")
	}
	var l List
	if err := json.Unmarshal(s.List, &l); err != nil {
		return nil, err
	}
	if now.After(l.Expires) {
		return nil, errors.New("viper-proxy: list expired")
	}
	return &l, nil
}
