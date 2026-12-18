package main

import (
	"fmt"
	"strings"
)

// ENV_CERT_STORE names the variable selecting the certificate store.
const ENV_CERT_STORE = "OINIT_CERT_STORE"

// certStore selects where 'oinit match' stores the ephemeral key and the
// certificate (OINIT_CERT_STORE).
type certStore string

const (
	certStoreAuto  certStore = "auto"  // ssh-agent if usable, else files
	certStoreAgent certStore = "agent" // ssh-agent only, never write the key to disk
	certStoreFile  certStore = "file"  // files only, never touch ssh-agent
)

// parseCertStore parses an OINIT_CERT_STORE value. Empty means auto. Any
// unknown value is an error rather than silently falling back to auto: a typo
// in "agent" must not lead to a private key being written to disk.
func parseCertStore(val string) (certStore, error) {
	switch s := certStore(strings.ToLower(strings.TrimSpace(val))); s {
	case "":
		return certStoreAuto, nil
	case certStoreAuto, certStoreAgent, certStoreFile:
		return s, nil
	default:
		return "", fmt.Errorf("invalid %s value %q (expected auto, agent or file)", ENV_CERT_STORE, val)
	}
}
