# Bundled plugin overrides

These first-party scripts extend or correct the matching CrossUsage plugins
without editing `vendor/crossusage/`. Some add permanent functionality; others
are temporary repairs for verified upstream defects.

For loading, file naming and the override API, see
[Plugin Overrides](../docs/plugin-overrides.md). The
[workaround register](../docs/upstream-plugin-workarounds.md) records known-bad
upstream revisions, exact repair scope, regressions and removal conditions.

## [codex.js](codex.js)

- Adds OpenCode multi-account discovery alongside the native `default` account,
  reading `auth.json` and optional `accounts.json` in
  `~/.local/share/opencode/` and `~/.config/opencode/`.
- Keeps native credential selection for `default`; selected OpenCode accounts
  never fall back to native credentials or another OpenCode source. Reloads and
  refreshes credentials from the selected source and persists refreshed tokens
  back to that source, rejecting detected account conflicts or persistence failure.
- Subscribes to both OpenCode files in each directory so changes trigger a
  provider refresh in the daemon.
- **CU-003:** makes optional reset-credit detail requests use the token/account
  pair from the successful usage request, including after token refresh.

Details: [multi-account discovery](../docs/usage.md#multi-account-discovery),
[authentication-source selection](../docs/configuration.md#authentication-sources),
[CU-003 and its removable scope](../docs/upstream-plugin-workarounds.md#cu-003-codex-reset-detail-credentials).
The account-routing and monitoring features are not temporary workarounds.

## [copilot.js](copilot.js)

- Adds OpenCode multi-account discovery for `github-copilot` credentials from the
  same auth/accounts file locations as Codex, alongside native `default` loading.
- Uses `auth.json` for the active OpenCode account and `accounts.json` data for
  inactive accounts when an account list is present. Each selected OpenCode
  account uses its own token without native or cross-file fallback.
- Subscribes to the four candidate files for daemon refresh. OpenCode routing
  does not add credential writes; default-account credential loading and writes
  are delegated to the native plugin.
- Keeps Pi and OpenCode tokens on public GitHub. Only the native account
  uses `GH_HOST` and domain-matched native token candidates.

Details: [native login selection](../docs/plugin-overrides.md#native-login-selection-in-crossusage-v170) and
[authentication-source selection](../docs/configuration.md#authentication-sources).
This is a first-party feature, not a temporary upstream-bug repair.

## [openrouter.js](openrouter.js)

Maintains isolated OpenCode, Pi and Claustrum credentials alongside native login.
Only an existing management key can supply workspace spend and activity.

**[CU-001](../docs/upstream-plugin-workarounds.md#cu-001-openrouter-usd-text):**
guards against overflow when converting very large finite dollar amounts to cents in `formatUsd`.
Native balance, spend and BYOK rendering otherwise run unchanged.

**[CU-010](../docs/upstream-plugin-workarounds.md#cu-010-openrouter-model-shares):**
calculates all model percentages in each activity window from unrounded spend,
or from tokens if the window has no spend.

## [cursor.js](cursor.js) and [cursor-nightly.js](cursor-nightly.js)

**[CU-009](../docs/upstream-plugin-workarounds.md#cu-009-cursor-spend-window):**
limits the displayed rolling cost to today and the preceding 29 local dates.
The host independently binds both exports to the login used to request quota.
Removing the window correction must not remove that binding.

## [deepseek.js](deepseek.js)

**CU-002:** preserves the currency of a CNY-only balance instead of labelling it
USD. USD remains preferred when available; CNY uses the explicit `currency`
format. No exchange-rate conversion or amount rescaling is performed.
`DEEPSEEK_INITIAL_BALANCE` must use the selected balance's currency.

Details: [CU-002](../docs/upstream-plugin-workarounds.md#cu-002-deepseek-balance-currency)
and [output units](../docs/json-output.md#progress-formats-and-units).

## [claude.js](claude.js)

Routes OpenCode, Pi and Claustrum accounts separately from native Claude Code.
Only native usage includes local Claude Code logs.
[CU-006](../docs/upstream-plugin-workarounds.md#cu-006-claude-profile-recovery)
respects the profile request's own retry deadline.
[CU-007](../docs/upstream-plugin-workarounds.md#cu-007-claude-duration-clocks-and-retry-after-anchor)
uses monotonic time for durations while retaining UTC for credential expiry.

## [gemini-apps.js](gemini-apps.js)

**CU-005:** tests separate Chromium profile cookie maps with Gemini's native
session predicate and chooses the first usable profile. This prevents a profile
with more optional cookies but no valid session from hiding a usable profile.
Uses `host.chromiumCookies.readProfiles` without changing the generic `read`
selection; cookies are never combined across profiles. Native environment
fallback and request/parsing behavior remain unchanged.

Details: [CU-005](../docs/upstream-plugin-workarounds.md#cu-005-gemini-apps-cookie-profile-selection)
and [Chromium source boundaries](../docs/crossusage_differences.md#chromium-cookie-sources).

## [opencode-go.js](opencode-go.js)

Adds a separate Pi account from `~/.pi/agent/auth.json` using the `opencode-go`
entry with `type: "api_key"` and a literal nonempty `key`. Native credentials and
history remain separate; Pi requests use the original official usage API without
credential writes or cross-source fallback. Subscribes to the Pi file even when
absent or excluded by source selection.

Details: [Pi credentials](../docs/plugin-overrides.md#pi-credentials).
This is a first-party feature, not a temporary upstream-bug repair.

## Maintenance

Before removing a temporary correction, follow the register's
[recheck and retirement procedure](../docs/upstream-plugin-workarounds.md#recheck-and-retirement-procedure):
prove the candidate native fix with only that correction disabled, retain its
regression tests, and preserve unrelated features. In particular, an upstream fix
for CU-003 does not justify deleting the whole Codex override.

Relative documentation links refer to the source checkout. For an installed
package copy, use the [repository documentation](https://github.com/chpock/openusage-cli/tree/main/docs).
