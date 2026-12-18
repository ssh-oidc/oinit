package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseCertStore(t *testing.T) {
	for in, want := range map[string]certStore{
		"": certStoreAuto, "auto": certStoreAuto, "AGENT": certStoreAgent,
		" file\n": certStoreFile,
	} {
		got, err := parseCertStore(in)
		assert.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"agnet", "files", "none", "1"} {
		_, err := parseCertStore(in)
		assert.Error(t, err, in)
	}
}
