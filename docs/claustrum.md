# Claustrum authentication

`openusage-cli` can read Claude subscription OAuth, Codex/ChatGPT subscription
OAuth and OpenRouter API keys through Claustrum's authorized consumer API. Each
readable matching credential becomes a separate account with
`account.origin: "claustrum"`. Copilot credentials are not supported by this
source: Claustrum's ordinary Copilot read returns an inference token, while the
quota endpoint needs the underlying GitHub token.

The integration does not open the vault database, resolve its master key, copy
provider keys to disk, or use another source when a selected credential fails.
Claustrum owns OAuth renewal. Native Claude/Codex local-log metrics are not
attributed to Claustrum accounts.

## Register this application

Start CortexKit with its Claustrum module available and make sure the operator's
`ck` command is available on `PATH`, then run:

```sh
openusage-cli claustrum-enroll
```

The command proposes the consumer name `openusage-cli`, prints the request ID and
approval instructions, and waits for operator approval. In a separate terminal:

```sh
ck auth enroll approve --request-id <request-id> --name openusage-cli
```

Enrollment approval and credential permissions remain separate in Claustrum, but
this command configures both steps. After saving the enrollment token, it runs
the operator command automatically:

```sh
ck auth grant --principal enrolled:openusage-cli --selector-kind category --selector llm-provider --operation read
```

This grants read access to **all current and future members of `llm-provider`**,
including providers that `openusage-cli` does not yet support. Standard Claude,
Codex and OpenRouter records belong to that category. A future provider added to
the application needs no new grant if its records are already in the category.
Nonstandard or older records must have the appropriate category assigned in
Claustrum; this application does not change record categories automatically.

Rerunning `claustrum-enroll` with a valid existing enrollment file performs the
grant again without proposing a new registration, asking for another approval,
or replacing the token. An identical existing grant is a successful no-op.
Existing installations can run this command once to configure category access.

The grant requires the operator authority available to `ck`, not just the
consumer's enrollment token. The subprocess is noninteractive, its output is
not forwarded, and it has a five-second execution deadline. If `ck` is missing,
refuses the operation or times out, setup fails explicitly but preserves the
issued enrollment. Check operator access and rerun `claustrum-enroll`; do not
repeat enrollment approval or delete a saved token to retry a failed grant.

During ordinary discovery, missing category read access produces a warning
explaining that only explicitly authorized credentials are visible and naming
`claustrum-enroll` as the setup command. Existing narrow grants still work. A
`list`-only grant does not authorize token reads or add a usage account. Ordinary
queries and daemon refreshes never run `ck auth grant` or restore permissions,
including intentionally revoked grants. Provider authentication errors do not
trigger permission repair.

Registration stores the enrollment token in `claustrum/enrollment.json` under
the configuration directory, normally `~/.config/openusage-cli/claustrum/enrollment.json`.
The dedicated `claustrum` directory is private (0700 on Unix), so registration
does not need to change permissions on the existing configuration directory.
This is a revocable bearer credential: protect the file even though it is not
the vault's master key. The application creates
private enrollment files, not `config.yaml`, and never prints the issued token.
Ordinary `query` and `run-daemon` executions do not enroll or create enrollment
files. Without the token file, this source creates no accounts and does not
connect to CortexKit.

## Connection discovery

The integration uses CortexKit's connection file and authenticated local
transport, not an HTTP vault endpoint. `SUBC_CONNECTION_FILE` selects one explicit
connection file and disables fallback discovery. Otherwise the native CortexKit
runtime, home and temporary-directory candidates are used. Set the same
environment for enrollment and the daemon; a systemd service does not inherit
variables from a later interactive shell.

Connection and RPC operations have deadlines. These are not a guarantee that
synchronous filesystem I/O on a stalled filesystem can be cancelled.

## Select the source

The built-in source list is `[native, opencode, pi, claustrum]`. Existing explicit
lists are never extended. To query only Claustrum accounts:

```sh
openusage-cli query --use-daemon=false \
  --enabled-plugins claude,codex,openrouter \
  --enabled-auth-sources '{"default":["claustrum"]}'
```

The same selection applies to `run-daemon`. See
[authentication-source configuration](configuration.md#authentication-sources).
Discovery may run for an excluded source, but excluded accounts receive no token
read or provider probe.

Account IDs normally take the form `claustrum:<credential-id>` and do not depend
on inventory order. Treat public IDs as opaque: the runtime's existing collision
normalization still applies. Labels use available account identity or the
credential ID; they are not stable identifiers. The existing core limit of
32 discovered accounts per provider still applies, including other sources and
descriptors excluded by source selection. Exceeding it is a provider-level
discovery error, not silent truncation.

Selection is based on credential protocol, not which vendors' models it can
reach:

The actual record kind is determined by `auth_method`, not the ID-derived
inventory `type` label.

- Claude requires `auth_method: oauth` and the `anthropic` refresh adapter.
- Codex requires `auth_method: chatgpt` and the `openai` refresh adapter. A plain
  OpenAI API key is not a Codex credential.
- OpenRouter requires `auth_method: apikey`, no refresh adapter, and either a
  mapping to the `openrouter` provider or its native `apikey:openrouter` ID,
  including labeled variants. Mapped API keys can have arbitrary IDs; a
  matching-looking ID does not turn an opaque secret or DSN into an API key.

Provider access still depends on the token's actual permissions and account
subscription. A successful vault read does not prove a usage endpoint accepts
that token.

## Refresh, errors and recovery

Each selected account obtains its current token when probed. The vault handles
expiry and renewal; the plugin must not run its native refresh or write-back for
that account. Provider HTTP 401 responses are reported with the served record
version, so Claustrum can reject stale reports and apply its own renewal policy.
An ambiguous HTTP 403 is not automatically reported as credential death: it can
mean missing permissions rather than an invalid token. If a post-report read
does not return a newer record version, the account's current probe fails without
resending the rejected token. A later normal refresh can retry after Claustrum's
cooldown. No sleeping probe or background retry loop is added.

Codex takes the account header from each served token's metadata, including
clearing it when absent. It never reuses an inventory or prior token's account
identity for a new token.

A failed credential read becomes that account's error. A failed inventory read
becomes a Claustrum error account without preventing other sources from running.
Refusals do not delete enrollment or pending registration state. A vault's
`auth_required` error needs operator reauthentication; transient failures can be
retried by a later normal refresh.

The enrollment file and discovered connection files are declared through
`host.fs.subscribeFile`, so their changes use the existing provider refresh
watcher. Vault-internal credential changes are observed on the next periodic or
explicit provider refresh; this integration does not watch the vault database.

Registration can resume a saved pending request when rerun. There is one
upstream protocol limit: an approved poll issues its token only once. If the
process or connection fails after the vault consumes that poll but before the
token is saved, repeating the poll cannot recover it. The command preserves
pending state and reports the need for operator recovery instead of silently
registering another client. Revocation and reissue are managed by `ck auth`; do
not borrow another application's enrollment token.

For lost-token recovery, `ck auth enroll reissue --name openusage-cli` prints a
raw token on stdout and the new generation separately on stderr. Reissue
invalidates the old token. Securely provision the private enrollment file as
`{"token":"<64 lowercase hex characters>","token_generation":<positive integer>}`
with mode 0600 in the owner-only directory. Do not redirect the raw stdout
directly into that JSON file. Rerun `claustrum-enroll` after provisioning to
configure the category grant without replacing the token. Denied or superseded pending state is retained for
explicit operator review rather than silently replaced.

The consumer contract was checked against Claustrum revision
`119f56b2b1cf6f16b93d1322e22a794e9884f956`. Regression tests use synthetic private
files, authenticated protocol peers and provider-response fixtures. They do not
establish live provider acceptance for a particular installation.
