# Plugin Overrides

Use plugin overrides to customize plugin behavior without editing `vendor/*`.

## Override directory resolution

Source checkout default lookup:

1. `<repo_root>/plugin-overrides`
2. `<cwd>/plugin-overrides`
3. `<executable_dir>/plugin-overrides`
4. packaged paths

Installed binary lookup:

1. `<prefix>/share/openusage-cli/plugin-overrides`
2. `/usr/share/openusage-cli/plugin-overrides`

## Override file naming

For plugin id `<id>`, first match wins:

1. `<id>.js`
2. `<id>.override.js`
3. `<id>/override.js`

## Runtime helper API

Override scripts run after plugin code and get `globalThis.__openusage_override`:

- `pluginId`
- `originalProbe(ctx)`
- `replaceProbe((ctx, originalProbe) => ...)`
- `wrapProbe((ctx, previousProbe, originalProbe) => ...)`
- `resetProbe()`

### Discovery helpers (reference)

When a plugin exports `discoverAccounts(ctx)`, the runtime calls it to
determine which accounts to probe. The discovery function receives the base
context (without `ctx.account`). Account descriptors are returned in
array order; that order is preserved throughout probing and cache
storage. The function may return a Promise for async discovery.

The core stores only public account identity (`id`, `origin`, optional `name`).
It never stores credentials, provider-specific metadata, or internal
discovery fields such as `errorPolicy`.

- `originalDiscoverAccounts` — the original bound function, or `null` if
  the plugin had none. This is a read-only reference; to replace
  discoverAccounts, use the
  [Declarative function overrides](#declarative-function-overrides)
  manifest instead.

### Account context

In discovery mode, each discovered account gets a fresh child context
inheriting from the base `__openusage_ctx`. Its `ctx.account.id` field
is immutable and matches the discovered account descriptor. The `origin`
field is **not** exposed on `ctx.account` — it is a runtime output
annotation only.

In single-account mode (no `discoverAccounts`), the probe still receives a child
context with `ctx.account = { id: "default" }` whose identity field is
immutable.

### Account descriptor fields

Account descriptors returned by `discoverAccounts` support the following
fields:

- `id` (required, non-empty string) — probe-time account identifier exposed as
  `ctx.account.id`.
- `origin` (optional string) — identifies the credential source. If absent,
  the runtime assigns `"native"` as the default. Known values:
  - `"native"` — credentials supplied by the original plugin.
  - `"opencode"` — OpenCode auth file credentials (Codex, Copilot, Claude and OpenRouter overrides).
  - `"pi"` — Pi auth file credentials (Codex, Copilot, Claude, OpenRouter and OpenCode Go overrides).
  - `"claustrum"` — authorized vault accounts for Claude, Codex and OpenRouter.
  - Future releases may introduce additional identifiers.
- `name` (optional string) — display label propagated to output
  `account.name`.
- `stableSubjectKey` (optional string) — stable identity key for host
  canonicalization when descriptor ids collide.
- `sourceRef` (optional string) — normalized source hint used for host
  canonicalization when descriptor ids collide.
- `originNamespace` (optional string) — additional canonicalization namespace
  (default: `"default"`).
- `errorPolicy` (optional string) — controls error suppression behavior
  (see [Discovery error policy](#discovery-error-policy)).

Output identity rules:

- If discovered descriptor ids are already unique, output `account.id` is
  preserved as-is.
- If descriptor ids collide, the runtime emits deterministic host-generated
  output ids (`acc_v1_<hash>`) to keep output ids unique while preserving
  probe-time `ctx.account.id`.
- If output ids still collide after normalization, the runtime returns a
  provider-level duplicate-output-id error.

### Authentication source selection

The core applies `enabled_auth_sources` to account descriptor `origin`
values before calling `probe`. Overrides describe all discovered accounts;
they do not interpret this configuration. An absent `origin` is `native`.
Plugins without discovery have a single implicit native account, which is
probed only when native authentication is enabled.

Validation and ID normalization use the complete discovery result before
filtering. Excluded accounts receive no probe call and produce no snapshot;
filtering all accounts clears the provider's cached snapshots. Discovery
still runs, so reads, logs, and file subscriptions from discovery or script
evaluation may include disabled sources. Discovery exceptions and contract
errors are provider-level errors and are not hidden by source selection.

A probe must use the source declared by its descriptor without falling
back to a different source. Reporting `origin` only in a probe result is
too late for selection and does not change the discovered account identity.
See [configuration.md](configuration.md#authentication-sources) for examples.

### Discovery error policy

Account descriptors may include an optional `errorPolicy` field that
controls error suppression behavior. This field is **never serialized**
into account output, cache, API responses, or `ctx.account`. It is a
private runtime directive only.

Supported values:

- `"hide-if-other-account"` — if this account's probe fails and the
  discovery yielded at least one other enabled account descriptor, the error
  snapshot is suppressed. If it succeeds, the result is retained. If
  no other descriptors exist, the error is retained.
- Any other string value or a non-string value is a discovery validation
  error and produces a provider-level error output.

Example:

```js
discoverAccounts(ctx) {
  return [
    { id: "primary" },
    { id: "secondary", errorPolicy: "hide-if-other-account" }
  ];
}
```

Override authors should use this policy for optional credential sources
whose failure should not produce visible errors when other sources are
available.

- If the `discoverAccounts` property accessor throws an exception (e.g.
  a Proxy trap), the runtime produces a single provider-level error
  output with the default account — it does not fall back to single-account mode.
- If `discoverAccounts` is present but not a function, the runtime
  produces a single provider-level error output with the default account.
- If `discoverAccounts` throws or returns a non-array, the runtime
  produces a single provider-level error output.
- If `discoverAccounts` returns descriptors with missing/empty id,
  invalid errorPolicy, or exceeds 32 entries, the runtime produces a
  single provider-level error output.
- If normalized output account ids collide, the runtime produces a single
  provider-level duplicate-output-id error.
- A valid empty array produces zero outputs (no probe calls).
- Per-account probe failures produce an error snapshot carrying that
  account's identity; other accounts are unaffected. When a discovery
  account has `errorPolicy: "hide-if-other-account"` and at least one
  other enabled account descriptor exists, the policy-suppressed failure snapshot
  is intentionally omitted from output (see
  [Discovery error policy](#discovery-error-policy)).
- In discovery mode, account identity is host-authoritative and comes from the
  discovered descriptor. The probe's returned `account` field is ignored and
  never used for identity validation.

### Subscriptions

All `subscribeFile` calls made during `discoverAccounts` and each
account probe are collected into a single provider-level subscription
set. File-monitor commands (`ClearProvider`/`ReplaceProvider`) are
sent once per provider with the unioned subscriptions.

### Refresh and cache

Each provider refresh atomically replaces that provider's entire cache
vector. A valid empty discovery list clears the provider's cached
snapshots. The bundled Codex, Copilot, Claude and OpenRouter overrides use
`discoverAccounts` for OpenCode and Pi discovery alongside the single default account.

### Claude and OpenRouter OpenCode credentials

Both overrides read only `~/.local/share/opencode/auth.json` and subscribe to
that path even when the file does not exist. Native credentials remain the
`default` account; a present provider entry adds `opencode-0` with
`origin: "opencode"` and name `OpenCode`. The core's `enabled_auth_sources`
selection applies independently to those accounts. A selected OpenCode account
never falls back to native credentials.

Claude requires an `anthropic` entry with `type: "oauth"`, nonempty `access`
and `refresh` strings, and a finite nonnegative `expires` number in milliseconds
since the Unix epoch. It uses the native OAuth usage/profile/refresh flow. Token
refresh re-reads the file and updates only the entry's `access`, `refresh` and
`expires`, preserving other entry fields and providers. Persistence failure is
an account error, not a successful refresh. A selected entry changed before the
save-time read is rejected rather than overwritten. The read/modify/write is not
a cross-process transaction with OpenCode: changes after that read can race, and
a partial filesystem write can damage the file. Live usage still requires the token's
server-granted permissions; no scopes are inferred from this file. Local Claude
Code spend metrics remain exclusive to the native account because those logs
cannot be attributed to the separate OpenCode login.

OpenRouter requires an `openrouter` entry with `type: "api"` and a nonempty
`key` string. It reuses native usage requests and retains the USD correction
below; it never writes credentials.

Missing files, whitespace-only files and absent provider entries add no
OpenCode account. An unreadable file, malformed nonempty JSON or invalid provider
entry produces an OpenCode error account without preventing native probing.
Native errors are hidden when another enabled account exists, as for Codex and
Copilot; successful native results remain visible. These overrides do not read
`accounts.json` or `~/.config/opencode/auth.json`. Their separate Pi source is
specified below.

### Pi credentials

Codex, Copilot, Claude, OpenRouter and OpenCode Go read **only**
`~/.pi/agent/auth.json` for Pi credentials. This fixed path is not overridden by
`PI_CODING_AGENT_DIR`. Each present provider entry adds a distinct `pi-0` account
with `origin: "pi"` and name `Pi`; a collision with an existing Codex/Copilot
route reserves the next free `pi-*` identifier. Selection remains in the core.
Selected Pi credentials never fall back to OpenCode or native credentials.

| Usage provider | Pi provider key | Accepted credential |
| --- | --- | --- |
| Claude | `anthropic` | `type: "oauth"`, nonempty `access` and `refresh`, finite nonnegative epoch-ms `expires` |
| Codex | `openai-codex` | OAuth fields above plus nonempty `accountId` |
| Copilot | `github-copilot` | `type: "oauth"`, string `access`, nonempty `refresh`, finite nonnegative epoch-ms `expires` |
| OpenRouter | `openrouter` | `type: "api_key"` with a literal nonempty `key`, or `type: "oauth"` with nonempty `access`, empty `refresh` and finite nonnegative `expires` |
| OpenCode Go | `opencode-go` | `type: "api_key"` with a literal nonempty `key` |

Pi's newer `openai` OAuth entry is **not** an alias for `openai-codex` and is
not read by the Codex override: its client, refresh protocol and API resource
are different. Ordinary Anthropic/OpenAI API keys do not provide subscription
quota access. Copilot uses `refresh`, which contains Pi's GitHub device-flow
token; `access` is a short-lived inference token and is not used for usage.
Copilot Enterprise credentials are rejected rather than sent to public GitHub.
OpenRouter and OpenCode Go API-key command/environment expressions are rejected,
never executed or transmitted as keys; credential-local `env` resolution is not
implemented. OpenRouter retains its independent USD correction. Neither provider
writes Pi credentials. OpenCode Go reuses the native official usage API; its
original OpenCode credential/database/history paths remain the `native` account,
not an additional `opencode` source.

All five overrides subscribe to the Pi file during evaluation, even when absent
or excluded from account probes. Missing/whitespace-only files and absent provider
keys add no Pi account. Unreadable/malformed documents and invalid present entries
produce Pi error accounts; other sources still probe independently.

Pi reads take a short shared lease. Claude/Codex refresh holds the same lease
through rereading the selected entry, deciding whether another holder already
supplied usable credentials, requesting refresh and saving. Unchanged rejected
tokens and changed but expired tokens still refresh. Only the selected entry's
token fields and expiry change; sibling providers and metadata are preserved.
Claude preserves Pi's five-minute renewal margin; Codex writes the expiry returned
by the legacy token endpoint. Save-time credential replacement, malformed refresh
expiry, lock/reload and persistence failures are visible account errors. Native
transient-refresh behavior otherwise remains unchanged, including using the same
prior token when it still succeeds. Local Claude Code/Codex logs are not added to
Pi accounts because they cannot be attributed to that login.

The shared host method is `ctx.host.fs.withAuthFileLock(path, operation)`, returning
the synchronous callback's value. It uses Pi 1.4's `proper-lockfile` protocol:
lexical absolute filename plus `.lock`, atomic directory creation, 30-second stale
and acquisition-wait thresholds, and a 2-second native heartbeat that continues
while JavaScript waits on native HTTP. It does not create the credential file or
its parent directory. Nested acquisition of the same lock and Promise results
are rejected. Private lease checks run before matching `writeText` truncation and
on callback completion; exceptions still release an owned lease, while a
compromised/replaced lock is not removed.

This is a cooperative expiring lease, not an atomic-file transaction or fencing
mechanism. It coordinates with Pi's lock-taking operations, not unlocked readers
or arbitrary writers. Manual lock removal, process suspension, path aliases and
incompatible lease settings retain protocol limitations; filesystem write failure
can still leave a partial document. OpenCode refresh remains unlocked as described
above. File monitoring retains its [symbolic-link limitation](provider-file-monitoring.md#symbolic-link-limitation).

### Claustrum credentials

Claude, Codex and OpenRouter add accounts from Claustrum's authorized scoped
inventory. `host.claustrum.discoverAccounts()` returns a JSON array containing
`credentialId`, `name` and optional `accountId`; it declares the private enrollment
file and connection-file dependencies through `host.fs.subscribeFile`.
`getCredential(credentialId)` returns JSON containing `accessToken`,
`recordVersion` and optional `expiresAt` (epoch milliseconds) and `accountId`.
Reads and failure reports are restricted to IDs discovered for that provider in
the same runtime context. Provider tokens are not fetched during discovery.

Each route uses `origin: "claustrum"` and a credential-derived ID. Claustrum owns
OAuth renewal and persistence; the overrides bypass native refresh/write-back
and native local-log metrics for these accounts. Genuine HTTP 401 responses are
reported through `reportAuthFailure(credentialId, recordVersion, status)` with the
served version. An ambiguous HTTP 403 is not automatically a credential-death
report. Read/discovery errors are scoped to Claustrum, not a signal to try another
source. See [setup and operational limits](claustrum.md).

## Example wrapper

```js
// plugin-overrides/codex.js
globalThis.__openusage_override.wrapProbe(function (ctx, previousProbe, originalProbe) {
  return previousProbe(ctx)
})
```

## AST patching (advanced)

You can patch non-exported plugin internals before `eval` by defining `globalThis.__openusage_ast_patch`:

```js
globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadAuth", with: "patchLoadAuth", mode: "wrap" },
    { target: "saveAuth", with: "patchSaveAuth", mode: "wrap" },
  ],
}

function patchLoadAuth(originalLoadAuth, ctx) {
  return originalLoadAuth(ctx)
}

function patchSaveAuth(originalSaveAuth, ctx, authState) {
  return originalSaveAuth(ctx, authState)
}
```

When patching is applied, original functions are renamed to `__openusage_original_<target>`.

For `mode: "wrap"`, the callback receives the renamed original function as its first
argument, followed by the target function's original arguments. For `mode: "replace"`,
the callback receives only the target function's original arguments. The `with` value
must name a callback available as `globalThis[with]` when the patched function runs.

`globalThis.__openusage_override` remains available for normal override helpers such as
`originalProbe`, `replaceProbe`, `wrapProbe`, and `resetProbe`.

## Declarative function overrides

Override scripts may declare function replacements declaratively via
`globalThis.__openusage_function_overrides`, placed alongside
`__openusage_ast_patch`. The manifest is processed after override evaluation
and uses the existing specific discovery override mechanism under the hood.

```js
globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "discoverAccounts", mode: "replace" }
  ]
};
```

**Whitelist:** The manifest currently accepts only the following values.
Invalid descriptors produce a visible error at startup:

| Field    | Allowed values               |
|----------|------------------------------|
| `target` | `"discoverAccounts"`         |
| `mode`   | `"replace"`                  |
| `with`   | any callable global function |

**Processing behavior:**

- **Absent manifest** (`null`, `undefined`, or missing): no-op.
- **Malformed manifest** (missing `functions` field, non-object, non-array):
  fails with a detailed error.
- **Invalid `target`** (anything other than `"discoverAccounts"`): fails with a
  visible error.
- **Invalid `mode`** (anything other than `"replace"`): fails with a visible error.
- **Missing or non-callable `with` reference**: fails with a visible error.

Each valid entry installs the named `with` function as the `discoverAccounts`
replacement. The callback receives `(ctx, originalDiscoverAccounts)` — matching
the existing override contract.

## Bundled monetary corrections

The OpenRouter override corrects monetary text to use the API's USD major units.
It preserves native progress values, credential precedence, requests and failures.
The shared `ctx.fmt.dollars` helper still accepts cents; its contract is unchanged.

The DeepSeek override preserves USD preference when both USD and CNY balances are
available. A CNY-only result uses `format: {kind: "currency", currency: "CNY"}`;
USD keeps `format: {kind: "dollars"}`. Amounts are not converted or rescaled.
`DEEPSEEK_INITIAL_BALANCE` must be the starting balance in the same currency as
the selected API balance. It is not an exchange-rate or USD-equivalent setting.
Currency selection is reset for each probe, including after failures, and does
not alter unrelated USD metrics or account/source routing.

These corrections target the pinned native plugin functions without modifying
vendored files. See the [JSON output reference](json-output.md#progress-formats-and-units) for
serialized currency units and [the update report](crossusage-updates/v1.6.1.md)
for the originating upstream defects and validation boundaries.

## Upstream repair maintenance

Temporary corrections to native plugin defects are recorded in the
[upstream plugin workaround register](upstream-plugin-workarounds.md). Each entry
identifies the verified defective revision, root cause, local interception points,
behavioral regressions and conditions for removing the correction after an
upstream fix. Read that register during every plugin update and before deleting
an override or one of its callbacks.

Not every override is temporary. Codex, Copilot, Claude and OpenRouter also
implement first-party OpenCode account discovery and routing. A native bug fix does not justify removing
those features. Prove corrected native behavior with only the relevant repair
disabled, retain the regression, and record the verified-good upstream revision
and removal disposition. Passing tests with the repair enabled is not evidence
that upstream fixed the defect.
