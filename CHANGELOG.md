# Changelog

User-visible changes to openusage-cli.
For releases before this changelog, see the [GitHub release archive](https://github.com/chpock/openusage-cli/releases).

## Unreleased

## v0.2.1

### Fixed

- Both Arch Linux AUR packages now depend on `libgcc` instead of `gcc-libs`, which Arch plans to remove.
  If you use `openusage-cli-git`, rebuild and reinstall it with the updated `PKGBUILD` to update the dependency recorded by pacman.

## v0.2.0

### Upgrade notes

- Remove `antigravity-cli` and `antigravity-ide` from `enabled_auth_sources` before restarting the daemon or running a direct query.
  These plugin IDs were retired in CrossUsage v1.7.0, and either configuration key now prevents startup.
  Use `antigravity` to configure the remaining plugin.
  Update `enabled_plugins` too if its masks match only the retired IDs; otherwise no plugins will start.
- Cursor and Cursor Nightly now appear as Grok Build and Grok Build Nightly.
  Their plugin IDs (`cursor` and `cursor-nightly`) did not change.

### Added

- Reuse OpenCode logins for Claude and OpenRouter, and Pi logins for Claude, Codex, GitHub Copilot, OpenRouter, and OpenCode Go.
  Codex and Copilot can also use Pi account lists.
- Use optional Claustrum credentials for Claude, Codex, and OpenRouter after running `claustrum-enroll`.
  Accounts show their email or, if absent, their credential ID.
- Antigravity can read quota from an installed `agy` CLI.
- Claude and Z.ai can report individual reset-credit expiries in JSON.
  OpenRouter can report workspace spending with an existing management key.

### Changed

- Updated the bundled CrossUsage plugins to v1.7.0.
  JetBrains AI continues to use only local files and a running local IDE, without cloud sign-in.
- Claude and Codex compute local usage from their logs without running `ccusage`.
- Logs at `WARN` include supported rate-limit headers from HTTP 429 responses without changing retry behavior.

### Fixed

- Keep provider state and authentication separate for each account across refreshes.
  Preserve Claude's per-account retry delays when the service rate-limits one account.
- Cursor spending uses the same login as quota and totals the last 30 local dates.
  A failed fetch for today's estimate no longer extends the month cache.
- Preserve JetBrains quota from local files when the local IDE request fails.
- Clean up running quota helper processes and temporary Fireworks credentials when the daemon stops or restarts.
- Mask known sensitive fields in HTTP previews and Copilot organization names in diagnostics without changing plugin responses.
