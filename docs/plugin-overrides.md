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
- `replacePrepareAccount((ctx, descriptor) => ...)`

### Discovery helpers (reference)

When a plugin exports `discoverAccounts(ctx)`, the runtime calls it to
determine which accounts to probe. The discovery function receives the base
context (without `ctx.account`). Account descriptors are returned in
array order; that order is preserved throughout probing and cache
storage. The function may return a Promise for async discovery.

The core retains validated routing and preparation metadata, never credentials
or private JavaScript registries. Internal fields such as `errorPolicy` and
`preparationRef` are not serialized into public account output.

- `originalDiscoverAccounts` — the original bound function, or `null` if
  the plugin had none. This is a read-only reference; to replace
  discoverAccounts, use the
  [Declarative function overrides](#declarative-function-overrides)
  manifest instead.

### Selected-account preparation

In discovery mode, an optional `prepareAccount(ctx, descriptor)` runs before each
enabled account's probe in its own persistent instance. It receives a fresh metadata copy from the
current coordinator discovery. Reread and validate only the selected source,
rebuild the context-private route, and return its current descriptor. The core
checks routing identity and `preparationRef` against discovery; coordinator
metadata remains authoritative for membership, presentation and error policy.
Changing the physical selector recreates only that account's instance.

Preparation may return a Promise. Invalid, mismatching or throwing preparation
retires that account, without fallback to another source or to discovery.
Only an absent method enables the existing account-local discovery fallback;
a present null, undefined or non-callable property is an error. There are no
original/wrap/reset preparation helpers. `replacePrepareAccount` installs a
callback receiving `(ctx, descriptor)`, not an original discovery function.

The maintained native Claustrum path installs fresh, selected-record-only native
permission metadata before preparation. It copies no credentials and adds no
JavaScript authorization method. Credential reads still require live server
permission. Native source failures keep account instances dormant with cleared
authority and one source-error output; successful empty or disabled selection
removes them. Discovery-only compatibility adapters keep their existing binding
behavior.

### Account context

In discovery mode, each probe receives a fresh child context object inside its
retained account instance, inheriting from `__openusage_ctx`. Its `ctx.account.id` field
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
- `preparationRef` (optional non-empty string) — private stable physical-source
  selector used by selected-account preparation. It is excluded from public JSON
  and canonical ID hashing. It must not contain credentials or depend on account
  order, name or active status.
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
OpenCode Go adds a Pi account alongside its native account.

### Native login selection in CrossUsage v1.7.0

Copilot uses `GH_HOST` only for the native account.
It defaults to `github.com` and accepts a GitHub Enterprise Cloud tenant such
as `octocorp.ghe.com`.
Native token candidates must match the selected host.
The OpenCode and Pi routes each supply only the selected GitHub credential to
`api.github.com`, even when native candidates or `GH_HOST` are present.

OpenCode Go supports native API keys and Console OAuth credentials.
The native database takes priority; the legacy file is considered only before
credential import, with `OPENCODE_API_KEY` as a process-environment fallback.
For OAuth, the usage and plan requests carry the selected organization when
available, and the plan cache depends on both token and organization.
The Pi account uses its own API key, never native Console credentials.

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

Codex, Copilot, Claude, OpenRouter and OpenCode Go read `~/.pi/agent/auth.json`.
Codex and Copilot also support the optional `~/.pi/agent/accounts.json` described
below. Neither path is overridden by `PI_CODING_AGENT_DIR`. Without a provider
list, a present `auth.json` entry adds an account named `Pi` with ID `pi-0`;
a collision with an existing Codex/Copilot route reserves the next free `pi-*`
ID. Both single and listed accounts have `origin: "pi"` and are selected by the
core. A selected Pi account never falls back to OpenCode or native credentials.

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

#### Codex and Copilot account lists

`~/.pi/agent/accounts.json` maps `openai-codex` and `github-copilot` to separate
lists. Each entry has a unique, nonempty `accountId` used as its account name.
Exactly one entry per list must have `isActive: true`. That entry reads the
provider's credential from `auth.json`; its own `data` is ignored. Each inactive
entry (`isActive: false` or omitted) contains its Pi OAuth credential in `data`,
with the fields in the table above. For Codex, `data.accountId` is the ChatGPT
account ID; it is separate from the outer `accountId` label. Listed account IDs
use `pi:<accountId>` unless that ID collides with an existing route.

If the list file is missing or whitespace-only, or the provider key is absent,
the override uses `auth.json` alone. A malformed file or invalid provider list
produces a Pi error instead of falling back. An invalid credential in a valid
list affects only that entry. Copilot never writes either Pi file. Codex saves
active credentials to `auth.json` and inactive credentials to the selected
`data` block in `accounts.json`. If the selected entry changes files or the
credential is replaced before saving, the refresh fails without writing.

All five overrides subscribe to `auth.json`; Codex and Copilot also subscribe to
`accounts.json`. Subscriptions include absent files and still apply when Pi
probes are disabled. A missing or whitespace-only `auth.json` or an absent
provider key adds no single-file account. Invalid Pi credentials do not prevent
other sources from being probed.

Pi reads take a short lease on each file they use. When Codex or Copilot selects
`auth.json`, it locks `accounts.json` first. This keeps the active selection, or
the absence of a provider list, stable while it reads the credential. An inactive
listed account needs only the `accounts.json` lock. Claude and Codex hold the required locks
through rereading the credential, deciding whether another holder already supplied
usable credentials, requesting refresh and saving. Unchanged rejected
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

For a correction that must access the original function's private lexical scope,
`mode: "inline"` accepts an anonymous synchronous ordinary function literal as
`with`. Its implementation replaces the target declaration in place; no callback
factory or original private reference is published globally. This is separate
from named global wrap/replace callbacks.

An `expressions` array can make exact structural replacements inside a named
function declaration:

```js
globalThis.__openusage_ast_patch = {
  expressions: [
    { target: "probe", match: "Date.now()", with: "ctx.host.time.monotonicMs()", count: 1 },
  ],
};
```

Both expression strings are parsed as JavaScript syntax. The positive literal
`count` is required; a missing/ambiguous target or a different occurrence count
fails visibly. Matching excludes nested function scopes and does not recursively
match inserted replacements. This is not a textual or regex substitution.

`ctx.host.time.monotonicMs()` returns milliseconds from a once-anchored epoch plus
native monotonic elapsed time. It is for duration throttles, not current UTC:
wall-clock changes do not affect it. Keep real `Date.now()` for credential expiry,
HTTP-date interpretation and absolute reset dates.

## Declarative function overrides

Override scripts may declare function replacements declaratively via
`globalThis.__openusage_function_overrides`, placed alongside
`__openusage_ast_patch`. The manifest is processed after override evaluation
and uses the specific discovery/preparation override helpers under the hood.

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
| `target` | `"discoverAccounts"`, `"prepareAccount"` |
| `mode`   | `"replace"`                  |
| `with`   | any callable global function |

**Processing behavior:**

- **Absent manifest** (`null`, `undefined`, or missing): no-op.
- **Malformed manifest** (missing `functions` field, non-object, non-array):
  fails with a detailed error.
- **Invalid `target`** (anything other than `"discoverAccounts"` or `"prepareAccount"`):
  fails with a visible error.
- **Invalid `mode`** (anything other than `"replace"`): fails with a visible error.
- **Missing or non-callable `with` reference**: fails with a visible error.

Each valid entry installs the named `with` function as the selected method's
replacement. Discovery callbacks receive `(ctx, originalDiscoverAccounts)`;
preparation callbacks receive `(ctx, descriptor)`.

## Bundled monetary corrections

OpenRouter now converts USD to cents natively.
The `formatUsd` wrapper guards only finite values that would overflow in that conversion.
It preserves native progress values, credential precedence, requests and failures.
The shared `ctx.fmt.dollars` helper still accepts cents; its contract is unchanged.
Only when the current key is identified as a management key does the plugin
read workspace key metadata and activity for spend totals.
The CLI does not acquire a management key or request broader permissions.

For OpenRouter activity, the [model-share correction](upstream-plugin-workarounds.md#cu-010-openrouter-model-shares)
uses unrounded spend for every model in a window with positive spend.
Otherwise it uses token counts for the entire window.
It does not change which models are shown or how their costs are rounded.

The DeepSeek override preserves USD preference when both USD and CNY balances are
available. A CNY-only result uses `format: {kind: "currency", currency: "CNY"}`;
USD keeps `format: {kind: "dollars"}`. Amounts are not converted or rescaled.
`DEEPSEEK_INITIAL_BALANCE` must be the starting balance in the same currency as
the selected API balance. It is not an exchange-rate or USD-equivalent setting.
Currency selection is reset for each probe, including after failures, and does
not alter unrelated USD metrics or account/source routing.

These corrections target the pinned native plugin functions without modifying
vendored files. See the [JSON output reference](json-output.md#progress-formats-and-units) for
serialized currency units and the [v1.6.1](crossusage-updates/v1.6.1.md) and
[v1.7.0](crossusage-updates/v1.7.0.md) reports for the upstream defects and validation boundaries.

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
