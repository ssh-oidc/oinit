package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChooseKeyAlgorithm(t *testing.T) {
	// Older CA without key_algorithms: RSA-4096 fallback.
	alg, err := chooseKeyAlgorithm(nil)
	assert.NoError(t, err)
	assert.Equal(t, "rsa-4096", alg.String())

	// CA order of preference is followed.
	alg, err = chooseKeyAlgorithm([]string{"rsa-4096", "ed25519"})
	assert.NoError(t, err)
	assert.Equal(t, "rsa-4096", alg.String())

	// Unknown (e.g. newer) algorithms are skipped.
	alg, err = chooseKeyAlgorithm([]string{"mlkem-768", "ecdsa-384"})
	assert.NoError(t, err)
	assert.Equal(t, "ecdsa-384", alg.String())

	// Nothing usable is an error.
	_, err = chooseKeyAlgorithm([]string{"mlkem-768"})
	assert.Error(t, err)
}
