package keyalg

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParse(t *testing.T) {
	valid := map[string]string{
		"ed25519":   "ed25519",
		"ED25519":   "ed25519",
		"ecdsa-256": "ecdsa-256",
		"ecdsa-384": "ecdsa-384",
		"ecdsa-521": "ecdsa-521",
		"rsa-3072":  "rsa-3072",
		"rsa-4096":  "rsa-4096",
		"rsa-16384": "rsa-16384",
	}
	for in, want := range valid {
		a, err := Parse(in)
		assert.NoError(t, err, in)
		assert.Equal(t, want, a.String(), in)
	}

	for _, in := range []string{"", "dsa", "rsa", "rsa-", "rsa-2048", "rsa-99999",
		"rsa-04096", "rsa-+4096", "rsa-4096x", "ecdsa-512", "ecdsa", "garbage"} {
		_, err := Parse(in)
		assert.Error(t, err, in)
	}
}

func TestParseList(t *testing.T) {
	got, err := ParseList([]string{"RSA-4096", "ed25519"})
	assert.NoError(t, err)
	assert.Equal(t, []string{"rsa-4096", "ed25519"}, got)

	_, err = ParseList(nil)
	assert.Error(t, err)
	_, err = ParseList([]string{"ed25519", "ED25519"})
	assert.Error(t, err)
	_, err = ParseList([]string{"ed25519", "rsa-1024"})
	assert.Error(t, err)
}

func TestGenerateAndMatches(t *testing.T) {
	names := []string{"ed25519", "ecdsa-256", "ecdsa-384", "ecdsa-521", "rsa-3072"}
	algs := make([]Alg, len(names))
	for i, n := range names {
		a, err := Parse(n)
		assert.NoError(t, err)
		algs[i] = a
	}

	for i, a := range algs {
		priv, pub, err := a.Generate()
		assert.NoError(t, err, names[i])
		assert.NotNil(t, priv)
		for j, b := range algs {
			assert.Equal(t, i == j, b.Matches(pub), "%s key vs %s", names[i], names[j])
		}
	}

	// RSA size must match exactly.
	_, pub3072, err := Alg{Kind: RSA, Bits: 3072}.Generate()
	assert.NoError(t, err)
	assert.False(t, Alg{Kind: RSA, Bits: 4096}.Matches(pub3072))
}
