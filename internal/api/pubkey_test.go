package api

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func sshKey(t *testing.T, key interface{}) ssh.PublicKey {
	t.Helper()
	var pub interface{}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case ed25519.PublicKey:
		pub = k
	}
	sk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestIsStrongPublicKey(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	tests := []struct {
		name   string
		key    ssh.PublicKey
		wantOK bool
	}{
		{"ed25519 accepted", sshKey(t, edPub), true},
		{"ecdsa p256 accepted", sshKey(t, ec256), true},
		{"rsa 3072 accepted", sshKey(t, rsa3072), true},
		{"rsa 2048 rejected", sshKey(t, rsa2048), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, reason := isStrongPublicKey(tt.key)
			if ok != tt.wantOK {
				t.Fatalf("isStrongPublicKey(%s) = %v (%q), want %v", tt.key.Type(), ok, reason, tt.wantOK)
			}
		})
	}
}

func TestMatchKeyAlgorithm(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	tests := []struct {
		name     string
		key      ssh.PublicKey
		algs     []string
		wantOK   bool
		wantName string
		wantPos  int
	}{
		{"ed25519 in list", sshKey(t, edPub), []string{"rsa-4096", "ed25519"}, true, "ed25519", 2},
		{"ed25519 not in list", sshKey(t, edPub), []string{"rsa-4096"}, false, "", 0},
		{"rsa exact size", sshKey(t, rsa3072), []string{"rsa-3072"}, true, "rsa-3072", 1},
		{"rsa size mismatch", sshKey(t, rsa3072), []string{"rsa-4096"}, false, "", 0},
		{"ecdsa curve match", sshKey(t, ec384), []string{"ed25519", "ECDSA-384"}, true, "ecdsa-384", 2},
		{"ecdsa curve mismatch", sshKey(t, ec256), []string{"ecdsa-384"}, false, "", 0},
		{"empty list refuses all", sshKey(t, edPub), nil, false, "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, pos, ok := matchKeyAlgorithm(tt.key, tt.algs)
			if ok != tt.wantOK || name != tt.wantName || pos != tt.wantPos {
				t.Fatalf("matchKeyAlgorithm(%s, %v) = (%q, %d, %v), want (%q, %d, %v)",
					tt.key.Type(), tt.algs, name, pos, ok, tt.wantName, tt.wantPos, tt.wantOK)
			}
		})
	}
}

func TestKeyAlgorithmRejectedError(t *testing.T) {
	msg := keyAlgorithmRejectedError("ssh-ed25519", []string{"rsa-4096", "ecdsa-384"})
	for _, want := range []string{"ssh-ed25519", "rsa-4096, ecdsa-384", "not a problem with your access token", "update oinit"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q lacks %q", msg, want)
		}
	}
}
