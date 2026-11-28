# Provider file monitoring

`openusage-cli` extends the upstream plugin host API with reactive file-dependency
tracking.  Plugins can declare exact file paths they depend on; when a declared
file changes, the daemon automatically refreshes the affected providers.

## Purpose

`openusage-cli` keeps a separate initialized JavaScript instance per account.
Discovery and credential routing are refreshed before account probes, while
plugin-local caches and request throttles can survive. Provider file monitoring
provides reactive targeted refresh when a credential or configuration file
changes, without waiting for the scheduled interval. It does not bypass plugin
throttling or guarantee a new usage request, and discovery can still perform I/O
when a probe returns plugin-cached data.

This is separate from the **daemon restart watcher**, which monitors plugins,
config, and binary files for the purpose of restarting the daemon process.  The
restart watcher is static (set at startup) and always triggers a full process
restart.  Provider file monitoring is dynamic (updated after every probe) and
triggers targeted cache refreshes without restarting the daemon.

## Plugin API: `ctx.host.fs.subscribeFile`

### Signature

```js
/**
 * Register an exact file dependency for the current provider refresh.
 *
 * @param {string} path - File path (absolute, relative, or tilde-prefixed).
 * @returns {boolean} - `true` when the path is accepted and recorded,
 *                      `false` for empty, whitespace-only, or structurally
 *                      invalid paths.
 */
ctx.host.fs.subscribeFile(path) -> boolean
```

### Path resolution

- **Tilde expansion**: a leading `~/` or bare `~` is expanded to the user's home
  directory via `dirs::home_dir()`.  Other paths are stored as provided.
- **Lexical normalization**: when the monitor actor processes the subscription,
  it resolves relative paths against the daemon's current working directory to
  produce lexical absolute paths.  No symlink canonicalization is performed,
  keeping declared paths and filesystem-event paths symmetric.
- **Invalid paths**: empty strings, whitespace-only strings, and paths without a
  parent component are silently rejected (`false` is returned).

### Deduplication

The same path may be declared by coordinator discovery, selected-account
preparation, compatibility-fallback discovery and multiple probes in one provider refresh. The first current-round existence
observation is retained when these declarations are combined. Each initialized
instance separately owns its evaluation-time paths even when another instance
declares the same path.

### Declaration-time existence

Each subscription records whether the file existed (was `stat`-able) at the
moment `subscribeFile` was called.  After replacement is installed, the actor
compares the recorded existence with the current state.  If they differ, it
queues a debounced refresh.  This covers both an absent file created during the
gap and a present file removed during the gap. Evaluation-time dependency paths
are re-sampled before subsequent invocations; their existence is not frozen at
first evaluation.

### When to call

Plugin and override evaluation runs once per initialized instance. Dependencies
may be declared during:

- **Plugin or override evaluation**: retained for that instance and re-declared
  with current existence before later invocations.
- **`discoverAccounts()`, `prepareAccount()` or `probe()`**: collected afresh for
  the current provider refresh, not accumulated across historical invocations.

The published list combines coordinator and participating account dependencies,
including declarations made before an error. Retiring an account removes its
account-only paths on the next replacement but preserves paths still declared by
other instances. Empty discovery/source selection still retains coordinator
candidates needed to notice account creation.

If authoritative discovery fails, account instances remain dormant and no account
probes run. Only the failed coordinator's current declarations are published;
account-only dependencies are not watched again until valid discovery resumes.
Recovery can be triggered by a coordinator dependency change or a scheduled
refresh. A normally returned native Claustrum source error is narrower: its
accounts stay dormant with cleared authorization, their previously declared
paths remain in the combined list, and unrelated enabled sources still run.
Dormant paths are re-sampled for current existence without executing account
JavaScript, so an already observed deletion cannot trigger repeated refreshes.
Successful empty inventory, absent enrollment or disabled selection retires those
accounts and removes their account-only paths.

If a file does not exist yet but may be created later, declare it during
evaluation so the monitor watches its parent directory for creation events.

### Example

```js
// Override or plugin entry script — declares dependencies during evaluation.
(function () {
  try {
    var ctx = globalThis.__openusage_ctx;
    if (ctx && ctx.host && ctx.host.fs && typeof ctx.host.fs.subscribeFile === "function") {
      ctx.host.fs.subscribeFile("~/.config/app/tokens.json");
      ctx.host.fs.subscribeFile("~/.local/share/app/auth.json");
    }
  } catch (_) {}
})();

// Inside probe() — declares dependencies during probe execution.
function probe(ctx) {
  // The same path is a no-op if already declared above.
  ctx.host.fs.subscribeFile("~/.config/app/tokens.json");
  // ... read and return usage data
}
```

## Daemon lifecycle

### Probe loop

During `DaemonState::refresh`, each provider goes through this sequence:

1. **ClearProvider**: the daemon sends a `ClearProvider` command to the monitor
   actor, removing all previous file subscriptions for this provider.  The
   daemon awaits the acknowledgement before proceeding to discovery/probes.
2. **Discovery and probes**: retained instances re-declare evaluation-time paths
   with current existence, then run coordinator discovery, enabled-account
   preparation (or compatibility local discovery) and probes. Dynamic declarations
   are collected for this refresh.
3. **ReplaceProvider**: the daemon sends a `ReplaceProvider` command with the
   combined subscription list. The monitor actor replaces the provider's
   subscriptions.  Individual file paths whose watch installation fails are
   silently skipped; the remaining paths are still registered.  The daemon
   awaits the acknowledgement.
4. **Cache**: this provider's output replaces its cache vector, including an empty
   result, before the next provider starts. Monitor failures do not prevent it.

Waiting for refresh serialization is cancellable. Once acquired, one owned task
holds serialization through execution and both publication steps, independently
of its caller. Stop rejects new refreshes and releases waiting HTTP callers;
HTTP and accepted-work draining share a five-second deadline. After expiry,
process exit or reexec may interrupt unfinished plugin or credential work.

### Error handling

If the monitor actor is unavailable (channel closed, or ack cancelled), the
daemon logs a warning and continues.  A failed or cancelled acknowledgement
never prevents probe execution or cache updates.  Individual watch registration
failures (for example OS-level watch limit exhaustion for a specific path) are
logged and that path is skipped, but other paths from the same probe are still
registered.

### Empty replacement

If no retained evaluation-time paths or current discovery/probe declarations
contribute files, the `ReplaceProvider` command carries an empty file list.
This removes all previous subscriptions for
that provider, so the provider will no longer receive targeted refreshes from
file changes.

## Debounce and coalescing

The monitor actor uses a single global trailing debounce:

- **Deadline**: 1 second after the most recent filesystem event that touched a
  registered file.
- **Behaviour**: when the deadline fires, the actor unions all provider IDs that
  were affected by events during the window, deduplicates them, sorts them, and
  emits a single `ProvidersChanged` event.
- **Command priority**: incoming `ClearProvider`/`ReplaceProvider` commands are
  processed immediately, even during a pending debounce deadline. Clearing a
  provider removes it from pending snapshots; commands do not themselves emit a
  refresh unless the replacement race check observes an existence transition.

The dispatcher task in the daemon:

1. Awaits the first `ProvidersChanged` event.
2. Runs `daemon.refresh(Some(ids))` inline — no detached child tasks.
3. After the refresh completes, drains any queued events via `try_recv` and
   unions their IDs.
4. Runs at most one follow-up refresh with the drained IDs.
5. Loops back to waiting for the next event.

## Many-to-many sharing

Multiple providers can subscribe to the same file.  When that file changes, all
dependent providers are refreshed. When a provider stops declaring a file, its
subscription is removed without affecting other providers that still depend on
the same file. The OS-level watch is removed only when its last target file is
removed from the watch root.

## Watch strategy

### Non-recursive frontier

When the immediate parent exists, the monitor watches that directory, not the
file itself, and not recursively.  This means:

- **File creation**: detecting a new file at a declared path works because the
  parent directory is watched for `Create` events.
- **File deletion**: detecting a deleted file works because the parent directory
  is watched for `Remove` events.
- **File modification**: detecting a modified file works because the parent
  directory is watched for `Modify` events.
- **Atomic replacement** (rename over): detected as a `Create` event on the new
  inode (or `Modify` depending on the filesystem).

### Absent file or parent

If the file's parent directory does not exist at subscription time, the monitor
uses the nearest existing, non-root ancestor as a **frontier** watch root.  The
watch remains non-recursive.  When the next directory component appears, the
monitor migrates the watch inward.  It therefore detects a later file creation,
including a directory that arrives already containing the target file.

The monitor never watches the filesystem root and never installs a broad
recursive home-directory watch.  If no existing non-root ancestor is available,
the dependency cannot be watched until a later probe declares it again.

### Migration on directory changes

When a watched parent directory is deleted, renamed, or recreated, the monitor
invalidates its old OS watch and reconciles every target attached to that root.
It migrates outward or inward as needed and installs a fresh watch before later
file changes are trusted.  A deletion or recreation of the declared file causes
a debounced targeted refresh; an intermediate directory change only changes
watch placement.

### Root safety

Paths whose parent is the filesystem root are skipped.  The monitor never
installs a watch on `/`.

## Codex and Copilot behaviour

Both the Codex and Copilot overrides predeclare their two OpenCode candidate
paths during **override evaluation** (before `probe()` is called).  This is the
sole subscription registration for these files; the fallback functions that read
them do not independently call `subscribeFile`.

The predeclared paths are:

1. `~/.local/share/opencode/auth.json`
2. `~/.config/opencode/auth.json`

- Both candidate paths are declared during override evaluation, so monitoring
  remains active even before discovery finds an OpenCode account.
- Discovery evaluates each candidate as a distinct account even when native
  credentials exist. Missing files are omitted; unreadable or malformed files
  produce account-specific errors.
- Monitoring remains predeclared. A later file creation, repair, deletion, or
  replacement triggers a provider refresh and a new discovery cycle.

Persistence and auth-priority behaviour for OpenCode accounts are defined by
the overrides and may differ from the upstream plugin contract.

## Claude and OpenRouter behaviour

The Claude and OpenRouter overrides predeclare only
`~/.local/share/opencode/auth.json` during override evaluation, including when
it is absent or account probes are disabled. Creation, repair, replacement and
deletion therefore use the same targeted refresh/discovery cycle. These providers
do not subscribe to `accounts.json` or the config-directory auth candidate.

## Pi authentication file

Codex, Copilot, Claude, OpenRouter and OpenCode Go predeclare
`~/.pi/agent/auth.json` during override evaluation. Codex and Copilot also
predeclare `~/.pi/agent/accounts.json`. Both declarations include absent files
and remain in effect when Pi probes are disabled. They are collected through the same
`ClearProvider` → discovery → `ReplaceProvider` lifecycle. Creation, repair,
replacement or deletion refreshes the affected providers without restarting the
daemon. Missing Pi files are not created during discovery. Authentication-file
locking is separate from monitoring; see [Pi credentials](plugin-overrides.md#pi-credentials).

## Symbolic link limitation

The monitor stores declared paths as lexical (non-canonicalised) paths.  If a
declared path is a symbolic link, the monitor watches the **link's parent
directory** for changes to the link entry itself.  External modifications to the
link's target (for example editing a file that the link points to without
touching the link) are **not** detected, because the watch is on the link's
parent, not the target's parent.

If the link is atomically replaced (the link entry itself is rewritten), the
parent directory fires a `Create`/`Modify` event and the change is detected.

## Operational notes

- The monitor actor is started before the initial plugin refresh, so the first
  probe's subscriptions are captured.
- When the monitor actor's OS-level watcher fails to initialise (for example
  `inotify` instance limit exhaustion), the daemon continues without dynamic
  provider monitoring.  All probes still execute and cache normally.
- Individual watch registration failures (for example a per-user `inotify` watch
  limit) cause that file path to be skipped, but other paths from the same probe
  are still registered.
- The dispatcher task is shut down before the monitor actor during graceful
  daemon shutdown, ensuring no in-flight refresh is interrupted by actor
  teardown.
- Subscription state is entirely in-memory.  After a daemon restart, all
  subscriptions are re-established by the next probe cycle.
