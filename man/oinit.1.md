% OINIT 1 "@DATE@" "oinit @VERSION@" "oinit Manual"

# NAME

oinit - obtain and manage SSH certificates for federated (OIDC) login

# SYNOPSIS

**oinit add** [**-y**|**--yes**] *ssh-host*[:*port*] [*ca-url*]

**oinit del** *ssh-host*[:*port*]

**oinit list**

**oinit match** *ssh-host*[:*port*] [*port*]

**oinit get-config**

**oinit** [**-v**|**--version**] [**-h**|**--help**]

# DESCRIPTION

**oinit** is the client for the oinit SSH certificate management system. It
provides federated, identity-based SSH login by automatically obtaining and
managing short-lived SSH certificates from an oinit Certificate Authority
(**oinit-ca**(8)). It integrates with OpenSSH and, when available,
**oidc-agent**(1).

Once a host is registered with **oinit add**, an SSH connection to that host is
transparently intercepted through a `Match exec` block written to the user's SSH
configuration. For each connection **oinit** obtains an OpenID Connect access
token, generates an ephemeral key pair of the type the CA asks for (RSA-4096 for
CAs that do not specify one), requests a signed certificate
from the CA, and loads it into **ssh-agent**(1) or stores it on disk (see
**CERTIFICATE STORAGE**), after which OpenSSH proceeds normally using the
certificate.

**oinit** has no configuration file of its own. Its behaviour is controlled by
environment variables (see **ENVIRONMENT**); **oinit get-config** prints them as
a file that can be sourced.

# COMMANDS

**add** [**-y**] *ssh-host*[**:**\ *port*] [*ca-url*]
: Register *ssh-host* for oinit management. If *ca-url* is omitted the CA is
auto-discovered (see **CA DISCOVERY**). Before the CA's public key is trusted,
its SHA256 fingerprint is printed and confirmation is requested; the accepted key
is written to *known_hosts* as a `@cert-authority` entry. Only accept a
fingerprint you have verified out of band. **-y**, **--yes** accepts the
fingerprint non-interactively (for scripted setups where it is verified by other
means).

**del** *ssh-host*[**:**\ *port*]
: Remove *ssh-host* from oinit management and clean up stored certificates. The
alias **delete** is also accepted.

**list**
: List all hosts currently managed by oinit.

**match** *ssh-host*[**:**\ *port*] [*port*]
: Fetch a certificate for a managed host. This is invoked automatically by
OpenSSH through the generated `Match exec` block (as `oinit match %h %p`) and is
rarely run by hand. Exits 0 if the host is managed, non-zero otherwise.

**get-config**
: Print the current configuration as a POSIX **sh**(1) file on standard output.
Each **oinit** setting from **ENVIRONMENT** is documented in comments.
Variables that are currently set are written as `export` lines; unset ones are
shown commented out, with their default where there is one. Access token
variables (`BEARER_TOKEN`, `ACCESS_TOKEN`, ...) and variables set by other
software (`SSH_AUTH_SOCK`, `XDG_RUNTIME_DIR`, `OIDC_SOCK`, ...) are omitted.
Typical use:
`oinit get-config > ~/.config/oinit.env`, edit, then `. ~/.config/oinit.env`
in the shell profile.

# OPTIONS

**-y**, **--yes**
: Accept the CA host-key fingerprint non-interactively during **add**.

**-v**, **--version**
: Print the oinit version and exit.

**-h**, **--help**
: Print a usage summary and exit.

# CA DISCOVERY

When *ca-url* is not given to **add**, the CA is discovered in two phases:

1. DNS TXT records: `_oinit-ca.`*hostname* then `_oinit-ca.`*parent-domain*
   (a TXT record contains the CA base URL).
2. HTTPS probes (fallback): `https://`*hostname*`/oinit/` then
   `https://`*parent-domain*`/oinit/`.

DNS TXT records are recommended for production. Discovery results are cached
(5 minutes on success, 1 minute on failure). CA operators are encouraged to also
publish the CA host-key fingerprint in a DNSSEC-signed TXT record
(`_oinit-ca-fp.`*hostname*) so it can be verified before **add** trusts it.

# ACCESS TOKEN DISCOVERY

An access token is located using the first source that yields one. Steps 1-4
implement the WLCG Bearer Token Discovery specification; `$EUID` is the
effective user ID.

1. The `BEARER_TOKEN` environment variable.
2. The file named by `BEARER_TOKEN_FILE`.
3. `$XDG_RUNTIME_DIR/bt_u$EUID` (e.g. `/run/user/1000/bt_u1000`), if
   `XDG_RUNTIME_DIR` is set.
4. `/tmp/bt_u$EUID` (not on Windows).
5. The environment variables `ACCESS_TOKEN`, `OIDC`, `OS_ACCESS_TOKEN`,
   `OIDC_ACCESS_TOKEN`, `WATTS_TOKEN`, `WATTSON_TOKEN`, in this order. These are
   not part of the WLCG specification and are only consulted if steps 1-4 found
   nothing.
6. **oidc-agent**(1): if running, the CA is queried for supported OIDC providers
   and a token is requested from the agent.
7. A manual prompt on the terminal.

Leading and trailing whitespace (space, `\t`, `\n`, `\v`, `\f`, `\r`) is stripped
from every candidate. An empty candidate, a missing file, or a token file that
fails the safety checks below moves on to the next step. A non-empty candidate
that is not a valid RFC 6750 bearer token stops discovery with an error.

Token files are only read if they are regular files (symbolic links are not
followed), owned by the effective user, and not writable by group or others;
otherwise they are ignored (visible with `OINIT_DEBUG`).

If the CA rejects a token, the error message names the source it came from. A
stale token file shadowing **oidc-agent** is a common cause.

# CERTIFICATE STORAGE

The ephemeral private key and the certificate are stored according to
`OINIT_CERT_STORE`:

`auto` (default)
: Use **ssh-agent**(1) if one is reachable via `SSH_AUTH_SOCK` and it is not
gpg-agent. Otherwise, or if the agent refuses the certificate, write the key and
certificate to *~/.ssh* (see **FILES**).

`agent`
: Use **ssh-agent**(1) only. If no usable agent is available or it refuses the
certificate, **oinit** fails. The private key is never written to disk.

`file`
: Write the key and certificate to *~/.ssh* only; **ssh-agent** is never
consulted.

An unrecognised value is an error, so that a typo cannot silently put a private
key on disk. Switching to `agent` does not delete key files left over from
earlier file storage; remove *~/.ssh/oinit\_\<host\>\_\<port\>*\* manually if needed.

# ENVIRONMENT

`OINIT_CERT_STORE`
: Certificate storage: `auto` (default), `agent` or `file`. See **CERTIFICATE
STORAGE**.

`BEARER_TOKEN`
: Access token (WLCG discovery step 1).

`BEARER_TOKEN_FILE`
: Path to a file containing an access token (WLCG discovery step 2).

`ACCESS_TOKEN`, `OIDC`, `OS_ACCESS_TOKEN`, `OIDC_ACCESS_TOKEN`, `WATTS_TOKEN`, `WATTSON_TOKEN`
: Access token, used only if the WLCG steps found none. The first non-empty one
wins.

`OIDC_AGENT_ACCOUNT`
: Pre-select a specific oidc-agent account (skips the provider prompt).

`OIDC_ISS`, `OIDC_ISSUER`
: Pre-select a specific OIDC issuer by URL. For tokens from the environment or a
file, the issuer is also sent to the CA (needed for opaque, non-JWT tokens).

`OINIT_DEBUG`
: Any non-empty value enables detailed debug logging.

`NO_COLOR`
: Any non-empty value disables coloured output.

The following variables are set by other software and read by **oinit**:

`XDG_RUNTIME_DIR`
: Directory of the token file `bt_u$EUID` (WLCG discovery step 3).

`SSH_AUTH_SOCK`
: Socket of the **ssh-agent**(1) used for certificate storage.

`GPG_AGENT_INFO`
: If set (or if `SSH_AUTH_SOCK` looks like a gpg-agent socket), the agent is
treated as gpg-agent, which cannot hold certificates.

`OIDC_SOCK`, `OIDC_REMOTE_SOCK`
: Socket of **oidc-agent**(1) (local unix socket, or remote TCP address).

# FILES

*~/.ssh/oinit_hosts*
: Per-user list of managed hosts and their CA URLs. See **oinit_hosts**(5).

*/etc/ssh/ssh_oinit_hosts*
: System-wide list of managed hosts. See **oinit_hosts**(5).

*~/.ssh/config*
: A `Match exec "oinit match %h %p"` block is added here by **add**.

*~/.ssh/known_hosts*
: The CA public key is written here as a `@cert-authority` entry.

*~/.ssh/oinit\_\<host\>\_\<port\>*, *~/.ssh/oinit\_\<host\>\_\<port\>-cert.pub*
: Private key and certificate, written when `OINIT_CERT_STORE` is `file`, or
`auto` without a usable ssh-agent (for example when gpg-agent is in use). Never
written with `agent`.

# EXAMPLES

Register a host, auto-discovering the CA (prompts to confirm the fingerprint):

    oinit add login.example.com

Register a host with an explicit CA URL and non-default SSH port:

    oinit add login.example.com:2222 https://ca.example.com:8443

Accept the CA fingerprint non-interactively in automation:

    oinit add -y login.example.com

List and then remove a managed host:

    oinit list
    oinit del login.example.com

Save the current settings, then always keep the private key out of the
filesystem:

    OINIT_CERT_STORE=agent oinit get-config > ~/.config/oinit.env
    echo '. ~/.config/oinit.env' >> ~/.profile

Inspect an issued certificate (file storage):

    ssh-keygen -L -f ~/.ssh/oinit_login.example.com_22-cert.pub

# SEE ALSO

**oinit_hosts**(5), **oinit-ca**(8), **oinit-shell**(8), **oinit-switch**(8),
**oidc-agent**(1), **ssh**(1), **ssh-agent**(1), **ssh-keygen**(1)

Full documentation lives in the project's `docs/` directory.

# AUTHOR

oinit is developed by the KIT-SCC m-team.
