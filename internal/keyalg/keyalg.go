// Package keyalg defines the client key algorithms a CA host group may accept
// for certification ("user-key-algorithms") and that the oinit client generates
// its ephemeral key pair with. The CA config, the CA API and the client share
// this package so the accepted names and their meaning live in one place.
//
// Algorithm names:
//
//	ed25519
//	ecdsa-256, ecdsa-384, ecdsa-521
//	rsa-<bits>   with MinRSABits <= bits <= MaxRSABits
package keyalg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// MinRSABits is the smallest RSA client key size that may be configured.
	MinRSABits = 3072
	// MaxRSABits bounds RSA key size; larger keys make client key generation
	// (which blocks an ssh login) impractically slow.
	MaxRSABits = 16384
)

// Kind is the key family of an algorithm.
type Kind int

const (
	Ed25519 Kind = iota
	ECDSA
	RSA
)

// Alg is a parsed key algorithm.
type Alg struct {
	Kind Kind
	// Bits is the RSA modulus size or the ECDSA curve size; 0 for Ed25519.
	Bits int
}

// Parse parses an algorithm name (case-insensitive).
func Parse(name string) (Alg, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "ed25519":
		return Alg{Kind: Ed25519}, nil
	case "ecdsa-256":
		return Alg{Kind: ECDSA, Bits: 256}, nil
	case "ecdsa-384":
		return Alg{Kind: ECDSA, Bits: 384}, nil
	case "ecdsa-521":
		return Alg{Kind: ECDSA, Bits: 521}, nil
	}
	if rest, ok := strings.CutPrefix(n, "rsa-"); ok {
		bits, err := strconv.Atoi(rest)
		if err != nil || strconv.Itoa(bits) != rest {
			return Alg{}, fmt.Errorf("invalid RSA key size in %q", name)
		}
		if bits < MinRSABits || bits > MaxRSABits {
			return Alg{}, fmt.Errorf("RSA key size in %q must be between %d and %d", name, MinRSABits, MaxRSABits)
		}
		return Alg{Kind: RSA, Bits: bits}, nil
	}
	return Alg{}, fmt.Errorf("unknown key algorithm %q", name)
}

// String returns the canonical name of the algorithm.
func (a Alg) String() string {
	switch a.Kind {
	case Ed25519:
		return "ed25519"
	case ECDSA:
		return fmt.Sprintf("ecdsa-%d", a.Bits)
	case RSA:
		return fmt.Sprintf("rsa-%d", a.Bits)
	}
	return "unknown"
}

// ParseList parses a list of algorithm names, returning their canonical names
// in the given order. Duplicates and an empty list are errors.
func ParseList(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("empty key algorithm list")
	}
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		a, err := Parse(name)
		if err != nil {
			return nil, err
		}
		s := a.String()
		if seen[s] {
			return nil, fmt.Errorf("duplicate key algorithm %q", s)
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// Matches reports whether pub is a key of exactly this algorithm (RSA keys
// must have exactly the configured modulus size, ECDSA keys the configured
// curve).
func (a Alg) Matches(pub ssh.PublicKey) bool {
	ck, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	switch k := ck.CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		return a.Kind == Ed25519
	case *ecdsa.PublicKey:
		return a.Kind == ECDSA && k.Curve.Params().BitSize == a.Bits
	case *rsa.PublicKey:
		return a.Kind == RSA && k.N.BitLen() == a.Bits
	}
	return false
}

// Generate creates a new key pair of this algorithm, returning the private key
// and its SSH public key.
func (a Alg) Generate() (crypto.Signer, ssh.PublicKey, error) {
	var priv crypto.Signer
	switch a.Kind {
	case Ed25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		priv = k
	case ECDSA:
		var curve elliptic.Curve
		switch a.Bits {
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		default:
			return nil, nil, fmt.Errorf("unsupported ECDSA size %d", a.Bits)
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		priv = k
	case RSA:
		k, err := rsa.GenerateKey(rand.Reader, a.Bits)
		if err != nil {
			return nil, nil, err
		}
		priv = k
	default:
		return nil, nil, fmt.Errorf("unsupported key algorithm")
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}
