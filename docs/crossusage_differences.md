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

`GH_HOST` is available through `host.env.get` only to `copilot` and
`OPENCODE_API_KEY` only to `opencode-go`.
These native login options do not change the credential source or destination
of accounts selected from Pi or OpenCode by first-party overrides.
This is a restriction of the JavaScript bridge, not an OS sandbox for custom code.

## JetBrains quota sources

The bundled `jetbrains-ai-assistant` probe can query a running IDE on
`127.0.0.1` and read local quota XML, Junie session data and IDE logs.
Its authenticated `/rpc` request bypasses proxies, including `ALL_PROXY`,
and cannot follow redirects.
An unavailable IDE does not suppress a valid local quota.

The host removes the cloud lookup from the exact bundled script before
execution, even without a `plugin-overrides` directory.
That probe neither reads Junie cloud credentials from disk or the keyring nor
refreshes OAuth tokens or sends license-acceptance headers.
A separate [error-handler correction](upstream-plugin-workarounds.md#cu-008-jetbrains-local-fallback)
keeps failed local reads nonfatal.
Keep the binary and its plugin snapshot together: the adaptation matches the
bundled script, not an arbitrary replacement sharing its ID.
Custom scripts and overrides are trusted code, not confined by this policy.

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

Native callers must preserve their successful read selector during refresh.
The [former Antigravity CLI correction](upstream-plugin-workarounds.md#cu-004-antigravity-cli-refresh-destination)
retired with the old caller; `antigravity` does not perform that keychain write.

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
Existing explicit helper options remain supported.
Fireworks uses an installed `firectl` and private temporary credentials.
The [v1.6.1 update report](crossusage-updates/v1.6.1.md) records the verified synthetic
paths and remaining interoperability limits. Browser/credential, SQLite and
external-helper sandbox denials are not evidence of positive backend behavior.

### Cursor spend

The bundled `cursor` and `cursor-nightly` scripts use the same access token for
quota, daily spend and month-to-date spend, including after a successful retry.
Only Stable can fall back to the CLI login when desktop and keyring credentials
are unavailable.
The plugin ignores encrypted desktop token fields and does not write to the CLI file.

The host evaluates the two exact shipped scripts inside a function, even without
an override directory.
The export callbacks are local to that function, not global names available to
subsequently evaluated overrides.
They do not select or refresh credentials a second time.
The public `cursorUsageExport` options do not accept a token to select a login.
The private cache key includes the plugin ID and a digest derived from the access
token, not the token itself.
A token change can require fetching spend again.
Keep the executable and plugin scripts from the same build.

Event costs are estimates at API rates (`≈`); billing CSV costs are on-demand charges.
New range cache entries preserve this distinction.
A legacy month total without source metadata is not assigned a guessed source.
If today's event request fails, the last estimate for today can still contribute
to the current response, but it does not start a new 45-minute month cache period.
The next month request retries.
An existing valid month entry keeps its original expiry.
Missing days can still trigger the usual CSV fallback.
The [rolling window correction](upstream-plugin-workarounds.md#cu-009-cursor-spend-window)
requires the bundled overrides and does not shorten the underlying export.

### Antigravity quota helper

Only `antigravity` receives `host.agy.usage()`.
Running the command is separate from finding an already-running local server.
For an `agy` server the plugin supplies an empty marker list, but both the pinned
Linux host and this CLI require a matching marker.
That discovery path returns no server; it does not prevent the command from running.

On Linux the host tries installed executables in absolute process `PATH`
directories, then `/usr/local/bin`, `~/.local/bin` and `~/.antigravity/bin`.
It does not install software or invoke a shell to locate it.
A failed version check or an unsupported usage command allows another candidate;
a sign-in or quota request failure does not.

The host runs only `agy --version` (3 seconds, 64 KiB) and `agy usage --json`
(15 seconds, 4 MiB).
These are per-command limits on execution and combined stdout and stderr.
Helper diagnostics report a status, not raw output.
The host passes its selected proxy settings to both commands through the environment.
The filesystem sandbox disables execution.
As with other installed helpers, use a trusted executable and search path:
the host does not sandbox the program or control its internal network behavior.

## Probe scope and diagnostics

The host remains probe-only.
Upstream's GUI account store, historical usage persistence, post-probe ingestion
and state-changing plugin actions are not exposed.
This includes the GUI-only Perplexity credential source and redeeming reset credits.
[Reset metadata](json-output.md) reports inventory, not authorization to spend it.
There is no successful no-op API claiming those features exist.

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
draining share a five-second deadline.
On expiry, process exit or reexec may interrupt unfinished plugin work, OAuth
renewal or credential writes. This adds no atomic credential-persistence guarantee.
Config, plugin and override changes still require the existing full-process
restart path; without restart watching they require manual restart.

On Linux the executor runs each `agy`, `firectl` or `ccusage` command in its
own process group and stops remaining group members even on normal completion.
The runner must retain the group leader's exit status until it signals the group.
With `SIGCHLD` explicitly ignored or `SA_NOCLDWAIT` set, Linux can discard that
status and reuse the group number before cleanup.
In that case the runner logs an error once and refuses to launch these commands.
It does not change signal settings for the process.
Launch the CLI with the default `SIGCHLD` disposition to use these helpers.

After the drain, before exit or self-restart, the daemon blocks further helper
launches and signals any active group with `SIGKILL`.
It allows up to 250 ms after signalling to collect the direct child's exit status
so a self-restart does not inherit a zombie.
It then removes the private workspace of the current Fireworks export, including
its temporary key. A timeout is logged and does not skip workspace cleanup.
The five-second drain is not a deadline for process creation or filesystem I/O.
The daemon does not scan for other processes or temporary directories.
Cleanup does not cover abrupt process death or descendants that leave the group.

Our existing per-operation timeouts remain in force rather than adopting
upstream's aggregate probe deadline. Helper-local budgets do not imply a total
probe bound, and compatibility-fallback discovery has no new aggregate timeout. Draining ready
JavaScript jobs has no job-count or time limit; a self-replenishing queue can
block the owning thread just as an infinite synchronous loop can.

Request URL logs mask known account and organization path segments and
sensitive query parameters separately, without modifying the request.
They hide nonempty URL fragments, which are not sent to the server.
HTTP response previews at `INFO` mask known path, cookie, token and email
patterns and string values for a fixed list of sensitive keys.
For a complete JSON object or array, masks operate on each decoded string
without altering field boundaries, order or duplicate keys.
The host truncates the preview after masking the visible values.
The plugin receives the original response text.

Masks can show the first and last four characters of longer values.
The host fully hides a matched compound path or cookie value when punctuation
could join separate identifiers.
Body text is not subject to the request URL's query-parameter rules.
Malformed JSON and arbitrary text get pattern-based masks only.
Neither form guarantees detection of arbitrary secrets.

The host also shortens the bundled Copilot billing warning because it repeats
an organization name outside the URL.
This rule depends on the warning prefix in the shipped plugin.
No live credentials were used to validate these patterns.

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

No bundled v1.7.0 probe invokes `host.ccusage`.
Claude and Codex query native log readers without launching a package manager
when local usage data is missing.
The upstream desktop history collectors are not part of this CLI.

For callers of the retained SDK method, the host uses `ccusage@20.0.2`
provider namespaces for Claude, Codex, Amp, Kimi,
Copilot and OpenCode (`opencode-go` aliases OpenCode). Unsupported providers do
not silently scan Claude. Only Claude/Codex retry legacy 18.0.11 commands after a
non-timeout failure; the runner priority remains bunx, pnpm, yarn, npm, then npx.

Candidate discovery checks `--version` through the same finite-job executor as
the query. An unavailable candidate does not hide another one; no verified
candidate produces `no_runner` before a package query. Availability timeout
continues discovery, while query timeout stops fallback. The existing 15 seconds
apply per invocation, not globally across candidates or an entire probe.

PATH enrichment retains literal `.nvm/alias/default` version-directory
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
