package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// legacyTokenVars are the non-WLCG environment variables that may carry an
// access token. They are consulted after the four WLCG discovery steps.
var legacyTokenVars = []string{"ACCESS_TOKEN", "OIDC", "OS_ACCESS_TOKEN",
	"OIDC_ACCESS_TOKEN", "WATTS_TOKEN", "WATTSON_TOKEN"}

// wlcgWhitespace is the C99 isspace() set, which the WLCG Bearer Token
// Discovery spec requires to be stripped from both ends of a token.
const wlcgWhitespace = " \t\n\v\f\r"

// trimToken strips leading and trailing whitespace as defined by the WLCG spec.
// (strings.TrimSpace would also strip Unicode spaces such as U+00A0.)
func trimToken(s string) string {
	return strings.Trim(s, wlcgWhitespace)
}

// b64tokenRe matches the RFC 6750 section 2.1 b64token syntax.
var b64tokenRe = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

// tokenEnv abstracts the process environment for discoverToken, so it can be
// tested without touching the real environment or filesystem.
type tokenEnv struct {
	getenv    func(string) string
	readFile  func(path string) (string, bool) // readTokenFile
	euid      int
	tmpTokens bool // whether the /tmp/bt_u$EUID step applies (not on Windows)
}

// discoverToken locates an access token following the WLCG Bearer Token
// Discovery specification, then the additional (legacy) variables:
//
//  1. BEARER_TOKEN
//  2. the file named by BEARER_TOKEN_FILE
//  3. $XDG_RUNTIME_DIR/bt_u$EUID (if XDG_RUNTIME_DIR is set)
//  4. /tmp/bt_u$EUID
//  5. ACCESS_TOKEN, OIDC, OS_ACCESS_TOKEN, OIDC_ACCESS_TOKEN, WATTS_TOKEN,
//     WATTSON_TOKEN
//
// Each candidate is whitespace-trimmed; an empty candidate (or a missing or
// rejected file) moves on to the next step. A non-empty candidate that is not
// a valid RFC 6750 b64token stops discovery with an error, as the spec
// recommends. Returns ("", "", nil) if no step yields a token; the caller
// then falls back to oidc-agent and the manual prompt.
func discoverToken(env tokenEnv) (token, source string, err error) {
	check := func(tok, src string) (string, string, error) {
		if !b64tokenRe.MatchString(tok) {
			return "", "", fmt.Errorf("the access token from %s is not a valid bearer token (RFC 6750)", src)
		}
		return tok, src, nil
	}

	// 1. BEARER_TOKEN
	if tok := trimToken(env.getenv("BEARER_TOKEN")); tok != "" {
		return check(tok, "environment variable BEARER_TOKEN")
	}

	// 2. BEARER_TOKEN_FILE
	if path := env.getenv("BEARER_TOKEN_FILE"); path != "" {
		if tok, ok := env.readFile(path); ok {
			return check(tok, "file "+path+" (BEARER_TOKEN_FILE)")
		}
	}

	// 3. $XDG_RUNTIME_DIR/bt_u$EUID
	if dir := env.getenv("XDG_RUNTIME_DIR"); dir != "" {
		path := filepath.Join(dir, fmt.Sprintf("bt_u%d", env.euid))
		if tok, ok := env.readFile(path); ok {
			return check(tok, "file "+path)
		}
	}

	// 4. /tmp/bt_u$EUID
	if env.tmpTokens {
		path := fmt.Sprintf("/tmp/bt_u%d", env.euid)
		if tok, ok := env.readFile(path); ok {
			return check(tok, "file "+path)
		}
	}

	// 5. Additional variables, not part of the WLCG spec.
	for _, name := range legacyTokenVars {
		if tok := trimToken(env.getenv(name)); tok != "" {
			return check(tok, "environment variable "+name)
		}
	}

	return "", "", nil
}

// tmpTokensSupported reports whether the /tmp/bt_u$EUID step applies on this
// platform.
func tmpTokensSupported() bool {
	return runtime.GOOS != "windows"
}
