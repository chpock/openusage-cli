# CrossUsage vs openusage-cli: behavior differences

This file documents intentional behavior differences between the pinned CrossUsage plugin host and this repository (`openusage-cli`). The upstream revision is recorded in [crossusage-upstream.md](crossusage-upstream.md).

## Environment variable resolution

- **Upstream CrossUsage behavior**: `host.env.get(name)` first checks the process environment, then falls back to launching shell commands (for example `printenv` through login/interactive shell modes) to discover variables that are only present in user shell initialization.
- **`openusage-cli` behavior**: `host.env.get(name)` reads from the process environment only. It does not launch a shell and does not run `printenv` fallback commands.

### Why upstream implemented shell fallback

Upstream runs in desktop/Tauri contexts where the app process may not inherit the same environment as an interactive terminal session. Shell fallback helps plugins find variables configured in shell startup files.

### Why `openusage-cli` removed shell fallback

`openusage-cli` is a daemon-first service. Launching shell startup logic during bootstrap/probe can cause operational problems:

- shell init can be slow and delay daemon startup;
- shell init can execute arbitrary user scripts with side effects;
- shell/job-control behavior can interfere with process lifecycle in interactive sessions.

For predictability and safety, `openusage-cli` treats the daemon process environment as the only source of truth.

## Provider file monitoring

- **Upstream CrossUsage behavior**: the plugin API does not include a file
  subscription mechanism.  Plugins read local files during each probe via
  `ctx.host.fs.*` synchronous I/O, and no reactive refresh occurs on file
  changes.
- **`openusage-cli` behavior**: extends the plugin API with
  `ctx.host.fs.subscribeFile(path)`.  Plugins can declare exact file
  dependencies.  When a declared file changes, the daemon debounces changes and
  performs a targeted cache refresh for the affected providers only (no daemon
  restart).  The monitor actor is independent of the static restart watcher.

For detailed documentation, see [Provider file monitoring](provider-file-monitoring.md).

## Cooperative authentication-file locking

`host.fs.withAuthFileLock(path, operation)` is a first-party synchronous host
extension used by Pi credential overrides. Upstream does not expose this method.
It uses Pi's lexical `.lock` directory protocol with a native heartbeat, validates
the authentication and sidecar paths against the filesystem policy, and checks
lease ownership before matching `writeText` calls. The callback receives no
arguments and must not return a Promise; same-lock reentry is rejected.

This coordinates Pi lock-taking reads and OAuth refresh/save operations without
adding a Node runtime or dependency. It is not an atomic-write or hostile-writer
guarantee. Protocol details, failure handling and limits are documented under
[Pi credentials](plugin-overrides.md#pi-credentials).

## Multi-account discovery

- **Upstream CrossUsage behavior**: the Rust host can receive a configured
  provider-account context, expose its `instanceId`, `baseProviderId`, and
  `label`, and provide credential-store access through `host.credentials`.
  It does not use this project's JavaScript `discoverAccounts(ctx)` mechanism.
- **`openusage-cli` behavior**: extends the plugin API with an optional
  `discoverAccounts(ctx)` export. When present, the runtime calls it to
  obtain an array of account descriptors, then probes each account
  sequentially with an inherited context containing an immutable `account`
  identity. Override scripts can replace discovery via the declarative
  `__openusage_function_overrides` manifest (see
  [Plugin Overrides](plugin-overrides.md#declarative-function-overrides)).

Our plugin context deliberately exposes an immutable `account` containing only
`id`; source origin and selection are handled by the Rust core. Upstream's
configured account store is not interchangeable with our source discovery and
must not be introduced by silently reinterpreting these identifiers.

For detailed documentation, see [Usage](usage.md) (multi-account discovery
section) and [Plugin Overrides](plugin-overrides.md).

## Linux credential service

The Linux host uses freedesktop Secret Service through a local session-bus Unix
socket for ordinary plugin keychain reads and writes. It does not expose the
upstream GUI account store or change the account model described above.

- Service-only and explicit-username selectors remain independent. Reads prefer
  the first unlocked matching item; an exclusively locked match fails without
  calling Unlock or Prompt.
- A subsequent write through the same selector retains the selected object and
  its actual service/username. Removed or changed selected identities fail rather
  than silently selecting a replacement or creating another item. A deliberately
  different explicit selector is an independent operation.
- New-item creation checks the native response and rejects required prompts
  without displaying them. No default collection is silently created or unlocked.
- Current-user lookup uses process USER/USERNAME and native OS lookup, not shell
  commands or an invented fallback username.
- Only filesystem and Linux abstract Unix session sockets are supported. Other
  D-Bus transports fail explicitly before connector/helper I/O. Operations use
  an asynchronous deadline and a joined worker; no detached I/O worker is left
  running after return.
- Store-operation failures use fixed SDK errors; remote error descriptions are
  not included in application messages. Standard pre-credential D-Bus handshake
  diagnostics remain available. The filesystem sandbox keeps this bridge disabled.

Identity validation and SetSecret are separate protocol operations, not a
cross-process compare-and-set guarantee. Live desktop keyring interoperability
is distinct from controlled encrypted-wire validation. See the
[update report](crossusage-updates/v1.6.1.md) for verified coverage and limits.

Native callers must preserve their successful read selector during refresh. The
[Antigravity CLI correction](upstream-plugin-workarounds.md#cu-004-antigravity-cli-refresh-destination)
repairs that caller without weakening the generic selector contract.

## Chromium cookie sources

The Linux host supports native Chromium profile discovery, exact host/name
filters and legacy v10/v11 decryption. It uses the credential service above for
safe-storage keys; v12/v20 encryption and non-Linux decryption fail explicitly.
This helper does not provide Firefox support.

- `host.chromiumCookies.read` retains upstream's first-complete/most-complete
  single-profile selection. The additive `readProfiles` method returns separate
  nonempty maps in discovery order, without joining profiles or exposing profile
  metadata. Both accept `{hosts: string[], names: string[]}` with nonempty arrays
  and members; returned maps associate requested names with string values.
  The [Gemini Apps correction](upstream-plugin-workarounds.md#cu-005-gemini-apps-cookie-profile-selection)
  applies that caller's existing session predicate; it does not change the generic
  reader's definition of completeness.
- Source files are opened read-only and copied into private temporary directories
  (`0700`, files `0600`) before SQLite queries. Database and WAL copies are
  independent operations, **not** a transactional source snapshot. This preserves
  native behavior through exclusive browser locks without claiming consistency
  during concurrent writes.
- Failures use fixed diagnostics. Cleanup is attempted before return; cleanup
  failure is surfaced and can leave private material requiring removal. The
  filesystem sandbox denies both SDK methods before reader/keyring work.

## Local metrics and optional exporters

The host implements local Claude/Codex/Pi/Grok scanners, Cursor transcript
estimates, Antigravity SQLite accounting, authenticated Cursor export analytics
and optional installed-firectl billing export. These are current metric inputs,
not the upstream GUI account manager or historical usage database/API. Physical
log totals do not prove attribution to the selected OAuth account; transcript
estimates are not billed-token measurements.

Native backends retain source-specific cache rules and bind authenticated cache
entries to the effective source/login. Cursor defaults installation selection
from the actual manifest ID rather than requiring upstream GUI account fields.
Existing explicit helper options remain supported. Fireworks does not install
firectl; temporary credentials are private and finite helper jobs are reaped.
The [update report](crossusage-updates/v1.6.1.md) records the verified synthetic
paths and remaining interoperability limits. Browser/credential, SQLite and
external-helper sandbox denials are not evidence of positive backend behavior.

## Probe scope and diagnostics

The host remains probe-only. Upstream's GUI account store, historical usage
persistence, post-probe ingestion and state-changing plugin actions are not
exposed. There is no successful no-op API claiming those features exist.

Unlike the pinned upstream host, `openusage-cli` retains an initialized JavaScript
runtime/context for each account for the lifetime of its daemon or local query
session. Plugin and override scripts are evaluated once per instance. Account
state is isolated; changing presentation metadata does not reset it, while
removing an account retires its instance. Independent local queries start new
sessions and do not share JavaScript state with previous processes.

Module-local caches, minimum request intervals and handled rate-limit backoff now
survive refreshes. `refresh=true`, file-triggered refresh and past-reset retries
refresh snapshots but do not force a new upstream request through those plugin
rules. In particular, Claude can return its previous usage values with its own
rate-limit warning after a handled 429. There is no generic Rust last-successful
snapshot fallback or host-generated stale-data field.

Discovery runs once per refresh in a separate persistent coordinator. Maintained
authentication adapters implement `prepareAccount(ctx, descriptor)` to reread only
the selected source and rebuild that instance's private route. The core validates
the returned routing identity and private `preparationRef`; changing the physical
selection retires only that account, without changing its public ID. Preparation
never transfers credentials or arbitrary JavaScript state between contexts.
Discovery-only plugins retain account-local discovery as a compatibility fallback
(up to one coordinator plus 32 local enumerations). Legacy providers without
discovery reuse one default-account instance.

Native Claustrum discovery passes only its fresh binding metadata to prepared
accounts, restricted to the selected raw credential ID. Actual credential reads
still check live paths and server authorization. A native source failure clears
all old authority and leaves its instances dormant: no preparations, probes or
credential RPCs run for them, and the current source-error snapshot replaces
rather than republishes their metrics. Successful empty inventory, absent
enrollment or disabled source selection removes them normally. This can retain
up to 32 dormant vault instances alongside the current account set; the normal
32-descriptor validation limit is unchanged. Deleted routing-key statistics are
merged into bounded aggregate counters rather than retained as historical keys.

All JavaScript objects remain on one owning OS thread; provider refreshes remain
serialized. Current time and file-dependency observations are refreshed without
replacing captured host objects. An uncaught invocation failure retires the
affected instance; a later refresh initializes it again rather than reusing
partially mutated state. A normally returned handled HTTP error does not itself
retire an instance. Returned Promises are resolved and ready jobs drained before
result decoding. Property access during decoding can also throw or enqueue jobs;
those effects must finish successfully before publication and reuse. A property
lookup exception stops decoding immediately, before another getter can replace
or clear it. A non-object result, absent/non-array `lines`, or a non-object
`lines` element retires that instance as a malformed result. Empty `lines`,
returned Error badges and individual-field validation retain their existing
normalization behavior. Missing or incorrectly typed optional fields keep their
existing defaults or omissions. This does not claim every dormant Promise has
settled. An uncaught ready-job exception,
including one encountered while waiting for a returned Promise or after decoding,
discards the candidate result and retires the instance without executing
abandoned work to recover a successful result.

Unexpected loss of the owning thread is a fatal executor error, not an ordinary
provider error: the daemon exits unsuccessfully rather than serving indefinitely
with a dead executor. The installed systemd unit can restart it; standalone mode
requires a manual restart. Orderly close and a cancelled caller are not fatal
owner failures. After refresh acquires serialization, its owned task completes
execution, subscriptions and cache publication even if its caller is cancelled.
Each completed provider is published before the next provider starts. Stop closes
refresh admission and releases HTTP refresh waiters; HTTP and accepted-refresh
draining share a five-second deadline. On expiry, process exit or reexec may
interrupt unfinished plugin work, OAuth renewal or credential writes. This adds
no atomic credential-persistence guarantee. Config, plugin and override changes still require the existing
full-process restart path; without restart watching they require manual restart.

Our existing per-operation timeouts remain in force rather than adopting
upstream's aggregate probe deadline. Helper-local budgets do not imply a total
probe bound, and compatibility-fallback discovery has no new aggregate timeout. Draining ready
JavaScript jobs has no job-count or time limit; a self-replenishing queue can
block the owning thread just as an infinite synchronous loop can.

Diagnostic copies redact known cookie pairs, Devin tokens, plaintext email,
account paths/query parameters and identity fields in addition to the previous
secret patterns. Real HTTP payloads are unchanged. The established partial
redaction convention is retained; it is not a guarantee that every arbitrary
secret representation can be recognized. No live credentials were used to
validate these patterns.

### HTTP 429 response headers

For `host.http.request` responses with status 429, the Rust bridge emits an
additional `WARN` record containing the plugin ID, method, redacted URL and
single-line JSON: `rate-limit response (429): {"headers":{...},"otherHeaderNames":[...]}`.
Use `--log-level=warn` or a more verbose level to see it; the built-in `error`
level suppresses it. This does not cover separate native Rust HTTP clients,
such as Cursor's usage-events client.

`headers` contains redacted values for rate-limit, retry-after, throttling,
quota and backoff name families (including hyphen/underscore spelling variants),
Anthropic priority quotas, `x-should-retry`, `date`, and request correlation
fields (`request-id`, `x-request-id`, `x-correlation-id`, `cf-ray`,
`x-amzn-requestid`, `x-amz-request-id`, `x-amzn-errortype`). Credential-like
names, including authorization, cookies, secrets and names ending in token/key,
are excluded even when they also match a diagnostic family. `otherHeaderNames`
lists all remaining names without their values, so unknown proprietary fields
can be discovered without dumping their contents.

Names are lowercase; repeated diagnostic fields retain all values in arrays.
Values are JSON-escaped and are not subject to the body preview's 500-byte cap;
non-UTF-8 bytes use replacement characters in the diagnostic copy. The record
is emitted before header validation and body reading, including when either
subsequently fails. Returned headers/body, retry behavior and existing HTTP
logging are unchanged. The partial-redaction limitation above still applies.

Relevant specifications and provider conventions:

- [RFC 6585 section 4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)
  permits optional `Retry-After` on 429;
  [RFC 9110 section 10.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
  defines its delay-seconds and HTTP-date forms.
- [IETF draft-11](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-ratelimit-headers-11)
  proposes `RateLimit` / `RateLimit-Policy` and documents deployed
  `X-RateLimit-*` / `X-Rate-Limit-*` variants. It is a draft, not a final RFC.
- [Anthropic API headers](https://platform.claude.com/docs/en/api/rate-limits#response-headers)
  include `anthropic-ratelimit-*` and `anthropic-priority-*`; these API docs do
  not guarantee the same fields on subscription OAuth usage endpoints.
- [Azure](https://learn.microsoft.com/en-us/rest/api/cosmos-db/common-cosmosdb-rest-response-headers)
  uses `x-ms-retry-after-ms`. The
  [Anthropic SDK](https://github.com/anthropics/anthropic-sdk-python/blob/main/src/anthropic/_base_client.py)
  also recognizes `retry-after-ms` and `x-should-retry`.

## SQLite

Generic `host.sqlite.query` and `exec` use bundled rusqlite; no external sqlite3
executable is required. Query returns a JSON-array string from a read-only MAIN
connection. Normal opens see WAL data and can read/create sidecars. Only an open
failure attempts the pinned immutable fallback, which may ignore WAL content;
query/row errors do not trigger that fallback. Blobs become lossy UTF-8 strings,
nonfinite reals become JSON null, and invalid UTF-8 TEXT is an error. Exec opens
or creates the database and executes a batch, returning undefined. Its native
open flags allow URI handling; missing parents are not created, and failed SQL
can leave a newly created empty database.

The filesystem policy validates the selected path, not arbitrary SQL or sidecar
access. Plugins are trusted to issue SQL; this is not an ATTACH/VACUUM filesystem
sandbox. The public hermetic probe sandbox still disables both methods before
database access. Controlled binding/native-consumer fixtures do not certify
installed application schemas or successful platform-specific fallback recovery.
No aggregate SQL/probe deadline is introduced.

## ccusage compatibility

The host uses `ccusage@20.0.2` provider namespaces for Claude, Codex, Amp, Kimi,
Copilot and OpenCode (`opencode-go` aliases OpenCode). Unsupported providers do
not silently scan Claude. Only Claude/Codex retry legacy 18.0.11 commands after a
non-timeout failure; the runner priority remains bunx, pnpm, yarn, npm, then npx.

Candidate discovery checks `--version` through the same finite-job executor as
the query. An unavailable candidate does not hide another one; no verified
candidate produces `no_runner` before a package query. Availability timeout
continues discovery, while query timeout stops fallback. The existing 15 seconds
apply per invocation, not globally across candidates or an entire probe.

PATH enrichment follows upstream's literal `.nvm/alias/default` version-directory
expansion, not general NVM alias/selector resolution. Alias files must be regular,
valid UTF-8 and at most 4096 bytes; the trimmed token permits ASCII letters,
digits and `-._`. Missing, unreadable or invalid input adds no directory. Shell
profiles and NVM commands are not executed. These controlled command/SDK checks
do not establish package-manager, registry or live-provider interoperability.

## Claustrum credential source

The first-party host adds `host.claustrum` for Claude, Codex and OpenRouter.
It discovers granted native-protocol credentials through Claustrum's scoped API
and supplies access tokens in memory only. It does not expose database or
master-key access, import upstream's GUI credential store, or attribute native
local logs to vault accounts. Claustrum owns OAuth renewal and persistence.
Registration is explicit through `claustrum-enroll`; normal startup does not
register a consumer or create its configuration. See [setup and limits](claustrum.md)
and the [host bridge contract](plugin-overrides.md#claustrum-credentials).
