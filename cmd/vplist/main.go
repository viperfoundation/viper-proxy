// Command vplist signs an ingress list. The list key stays with whoever publishes lists; clients carry only
// its public half (Config.ListKey).
//
//	vplist -key list.key -pub                    print the public key
//	vplist -key list.key -ttl 720h < list.json   sign {"version":..,"ingresses":[..]} to stdout
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/viperfoundation/viper-proxy/client"
)

func main() {
	keyPath := flag.String("key", "list.key", "Ed25519 private key file (hex seed, created if missing)")
	pub := flag.Bool("pub", false, "print the public key and exit")
	ttl := flag.Duration("ttl", 30*24*time.Hour, "how long the list is valid")
	flag.Parse()
	priv, err := load(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	if *pub {
		fmt.Println(hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
		return
	}
	var l client.List
	if err := json.NewDecoder(os.Stdin).Decode(&l); err != nil {
		log.Fatal(err)
	}
	l.Expires = time.Now().Add(*ttl).UTC().Truncate(time.Second)
	b, err := client.SignList(l, priv)
	if err != nil {
		log.Fatal(err)
	}
	os.Stdout.Write(append(b, '\n'))
}

func load(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: not a hex Ed25519 seed", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	return ed25519.NewKeyFromSeed(seed), os.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600)
}
