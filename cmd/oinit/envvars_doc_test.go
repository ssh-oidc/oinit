package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEnvVarsDocumented keeps --help, the man page and docs/oinit.md in sync
// with the registry.
func TestEnvVarsDocumented(t *testing.T) {
	usage := USAGE + envUsage()
	for _, doc := range []string{"../../man/oinit.1.md", "../../docs/oinit.md"} {
		data, err := os.ReadFile(doc)
		require.NoError(t, err)
		for _, v := range envVars {
			for _, n := range v.Names {
				assert.True(t, strings.Contains(string(data), n), "%s missing from %s", n, doc)
				if v.External {
					assert.False(t, strings.Contains(usage, n), "%s must not be in --help", n)
				} else {
					assert.True(t, strings.Contains(usage, n), "%s missing from --help", n)
				}
			}
		}
		assert.True(t, strings.Contains(string(data), COMMAND_GET_CONFIG), "get-config missing from %s", doc)
	}
}
