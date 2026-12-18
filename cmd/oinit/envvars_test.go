package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteConfig(t *testing.T) {
	vars := map[string]string{
		ENV_CERT_STORE:       "file",
		"OIDC_AGENT_ACCOUNT": `it's $(touch pwned) "x"`,
		"BEARER_TOKEN":       "SECRET-BEARER",
		"ACCESS_TOKEN":       "SECRET-ACCESS",
		"SSH_AUTH_SOCK":      "/tmp/agent\nexport INJECTED=1",
	}
	var buf bytes.Buffer
	writeConfig(&buf, func(k string) string { return vars[k] })
	out := buf.String()

	assert.NotContains(t, out, "SECRET-")
	assert.Contains(t, out, "export OINIT_CERT_STORE='file'\n")
	assert.NotContains(t, out, "SSH_AUTH_SOCK")
	assert.NotContains(t, out, "\nexport INJECTED")
	for _, v := range envVars {
		for _, n := range v.Names {
			if v.Secret || v.External {
				// Neither an assignment (commented or not) nor a mention
				// of its value state. ("OIDC" alone also occurs as a word.)
				assert.NotRegexp(t, `\b`+n+`=`, out, "variable %s must not appear", n)
				assert.NotContains(t, out, n+" is ", "variable %s must not appear", n)
			} else {
				assert.Contains(t, out, n)
			}
		}
	}

	// Source the output in sh and check the round trip of the tricky value.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh available")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "oinit.env")
	require.NoError(t, os.WriteFile(f, buf.Bytes(), 0o600))
	cmd := exec.Command("sh", "-c", `. "$1" && printf '%s|%s|%s' "$OIDC_AGENT_ACCOUNT" "$OINIT_CERT_STORE" "${INJECTED-unset}"`, "sh", f)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	got, err := cmd.Output()
	require.NoError(t, err)
	assert.Equal(t, vars["OIDC_AGENT_ACCOUNT"]+"|file|unset", string(got))
	_, err = os.Stat(filepath.Join(dir, "pwned"))
	assert.True(t, os.IsNotExist(err), "command substitution must not run")
}

func TestWriteConfigInvalidStoreWarns(t *testing.T) {
	var buf bytes.Buffer
	writeConfig(&buf, func(k string) string {
		if k == ENV_CERT_STORE {
			return "agnet"
		}
		return ""
	})
	assert.Contains(t, buf.String(), "# WARNING: invalid OINIT_CERT_STORE")
}
