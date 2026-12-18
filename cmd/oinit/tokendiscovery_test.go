package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTokenEnv builds a tokenEnv from a variable map and a file map.
func fakeTokenEnv(vars, files map[string]string) tokenEnv {
	return tokenEnv{
		getenv: func(k string) string { return vars[k] },
		readFile: func(p string) (string, bool) {
			tok := trimToken(files[p])
			return tok, tok != ""
		},
		euid:      1000,
		tmpTokens: true,
	}
}

func TestDiscoverToken(t *testing.T) {
	xdgFile := filepath.Join("/run/user/1000", "bt_u1000")

	cases := []struct {
		name       string
		vars       map[string]string
		files      map[string]string
		wantToken  string
		wantSource string
		wantErr    bool
	}{
		{name: "nothing found"},
		{
			name:      "BEARER_TOKEN beats ACCESS_TOKEN",
			vars:      map[string]string{"ACCESS_TOKEN": "acc", "BEARER_TOKEN": "bear"},
			wantToken: "bear", wantSource: "environment variable BEARER_TOKEN",
		},
		{
			name:      "BEARER_TOKEN is whitespace-trimmed",
			vars:      map[string]string{"BEARER_TOKEN": " \t\vtok\f\r\n"},
			wantToken: "tok", wantSource: "environment variable BEARER_TOKEN",
		},
		{
			name:      "whitespace-only BEARER_TOKEN is skipped",
			vars:      map[string]string{"BEARER_TOKEN": " \n", "BEARER_TOKEN_FILE": "/f"},
			files:     map[string]string{"/f": "fromfile\n"},
			wantToken: "fromfile", wantSource: "file /f (BEARER_TOKEN_FILE)",
		},
		{
			name:      "missing BEARER_TOKEN_FILE falls through to XDG",
			vars:      map[string]string{"BEARER_TOKEN_FILE": "/missing", "XDG_RUNTIME_DIR": "/run/user/1000"},
			files:     map[string]string{xdgFile: "xdg"},
			wantToken: "xdg", wantSource: "file " + xdgFile,
		},
		{
			name:      "XDG token file beats ACCESS_TOKEN",
			vars:      map[string]string{"ACCESS_TOKEN": "acc", "XDG_RUNTIME_DIR": "/run/user/1000"},
			files:     map[string]string{xdgFile: "xdg"},
			wantToken: "xdg", wantSource: "file " + xdgFile,
		},
		{
			name:      "/tmp token file used when XDG has none",
			vars:      map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"},
			files:     map[string]string{"/tmp/bt_u1000": "tmp"},
			wantToken: "tmp", wantSource: "file /tmp/bt_u1000",
		},
		{
			name:      "/tmp token file beats ACCESS_TOKEN",
			vars:      map[string]string{"ACCESS_TOKEN": "acc"},
			files:     map[string]string{"/tmp/bt_u1000": "tmp"},
			wantToken: "tmp", wantSource: "file /tmp/bt_u1000",
		},
		{
			name:      "legacy variables in registry order",
			vars:      map[string]string{"WATTS_TOKEN": "w", "OIDC": "o"},
			wantToken: "o", wantSource: "environment variable OIDC",
		},
		{
			name:      "JWT-shaped token accepted",
			vars:      map[string]string{"BEARER_TOKEN": "eyJh.eyJz.c2ln-_=="},
			wantToken: "eyJh.eyJz.c2ln-_==", wantSource: "environment variable BEARER_TOKEN",
		},
		{
			name:    "invalid token stops discovery",
			vars:    map[string]string{"BEARER_TOKEN": "two words", "ACCESS_TOKEN": "acc"},
			wantErr: true,
		},
		{
			name:    "invalid token in file stops discovery",
			vars:    map[string]string{"ACCESS_TOKEN": "acc"},
			files:   map[string]string{"/tmp/bt_u1000": "a\nb"},
			wantErr: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tok, src, err := discoverToken(fakeTokenEnv(c.vars, c.files))
			if c.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.wantToken, tok)
			assert.Equal(t, c.wantSource, src)
		})
	}

	t.Run("no /tmp step when unsupported", func(t *testing.T) {
		env := fakeTokenEnv(nil, map[string]string{"/tmp/bt_u1000": "tmp"})
		env.tmpTokens = false
		tok, _, err := discoverToken(env)
		require.NoError(t, err)
		assert.Empty(t, tok)
	})
}
