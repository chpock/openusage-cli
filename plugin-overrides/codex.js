// ── Codex override: account discovery + source routing ────────────
// This override adds OpenCode, Pi and Claustrum accounts to the Codex plugin.
// Selected OpenCode accounts enter the native provider-auth branch with its
// extra-account isolation guard; the default account keeps native fallback.

globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadAuthFromProviderAccount", with: "patchLoadAuthFromProviderAccount", mode: "wrap" },
    { target: "isExtraAccountInstance", with: "patchIsExtraAccountInstance", mode: "wrap" },
    { target: "reloadAuthState", with: "patchReloadAuthState", mode: "wrap" },
    { target: "probeWithAuthState", with: "patchProbeWithAuthState", mode: "wrap" },
    { target: "fetchUsage", with: "patchFetchUsage", mode: "wrap" },
    { target: "fetchResetCredits", with: "patchFetchResetCredits", mode: "wrap" },
    { target: "saveAuth", with: "patchSaveAuth", mode: "wrap" },
    { target: "refreshToken", with: "patchRefreshToken", mode: "wrap" },
    { target: "needsRefresh", with: "patchNeedsRefresh", mode: "wrap" },
    { target: "queryTokenUsage", with: "patchQueryTokenUsage", mode: "wrap" }
  ]
};

globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" }
  ]
};

// AST callback aliases must be declared at top level for the transformer.
// Only these public callbacks escape the closure; credentials and helpers do not.
var patchLoadAuthFromProviderAccount = (function () {

// ── Helpers ───────────────────────────────────────────────────────

function isNonEmptyString(v) {
  return typeof v === "string" && v.length > 0;
}

function isPlainObject(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function logWarn(ctx, msg) {
  try {
    if (ctx && ctx.host && ctx.host.log) {
      if (typeof ctx.host.log.warn === "function") {
        ctx.host.log.warn(msg);
      } else if (typeof ctx.host.log === "function") {
        ctx.host.log("warn", msg);
      }
    }
  } catch (_) {}
}

function parseJsonStrict(text) {
  if (!isNonEmptyString(text)) return null;
  return JSON.parse(text);
}

function parseCredentialObject(block, origin) {
  if (origin === "pi" && (!isPlainObject(block) || block.type !== "oauth" ||
      !isNonEmptyString(block.refresh) || !block.refresh.trim() ||
      !isNonEmptyString(block.accountId) || !block.accountId.trim() ||
      typeof block.expires !== "number" || !Number.isFinite(block.expires) || block.expires < 0)) {
    return { error: "Invalid Pi openai-codex OAuth credentials." };
  }
  if (!isPlainObject(block)) {
    return { error: "Provider block is not an object" };
  }

  var accessToken = isNonEmptyString(block.access) ? block.access.trim() : "";
  if (!accessToken) {
    return { error: "Provider block has no access token" };
  }

  var refreshToken = isNonEmptyString(block.refresh) ? block.refresh.trim() : "";
  var accountIdFromBlock = isNonEmptyString(block.accountId) ? block.accountId.trim() : "";

  return {
    credential: {
      access_token: accessToken,
      refresh_token: refreshToken,
      expiresAt: origin === "pi" ? block.expires : undefined
    },
    accountIdFromBlock: accountIdFromBlock
  };
}

function buildAuthStateFromCredential(cred, route) {
  var auth = {
    last_refresh: new Date().toISOString(),
    tokens: {
      access_token: cred.access_token || "",
      refresh_token: cred.refresh_token || ""
    }
  };
  if (route.accountId) {
    auth.tokens.account_id = route.accountId;
  }
  return {
    source: route.origin || "opencode",
    expiresAt: cred.expiresAt,
    auth: auth,
    authPath: route.path,
    providerKey: route.providerKey
  };
}

// ── Route registry ────────────────────────────────────────────────
// Populated by discoverAccounts. Each entry maps accountId -> route.
var routes = {};

// ── discoverAccounts ──────────────────────────────────────────────
// Scans OpenCode auth/accounts candidates and yields one account
// per resolved route.

var OPENCODE_SOURCES = [
  {
    authPath: "~/.local/share/opencode/auth.json",
    accountsPath: "~/.local/share/opencode/accounts.json"
  },
  {
    authPath: "~/.config/opencode/auth.json",
    accountsPath: "~/.config/opencode/accounts.json"
  }
];
var OPENAI_PROVIDER_KEY = "openai";
var PI_AUTH_PATH = "~/.pi/agent/auth.json";
var PI_PROVIDER_KEY = "openai-codex";

function discoverAccounts(ctx, originalDiscoverAccounts) {
  var keys = Object.keys(routes);
  for (var k = 0; k < keys.length; k++) {
    delete routes[keys[k]];
  }

  var accounts = [];

  if (typeof originalDiscoverAccounts === "function") {
    try {
      var origAccounts = originalDiscoverAccounts(ctx);
      if (Array.isArray(origAccounts)) {
        for (var oi = 0; oi < origAccounts.length; oi++) {
          accounts.push(origAccounts[oi]);
        }
      }
    } catch (_) {}
  } else {
    accounts.push({
      id: "default",
      errorPolicy: "hide-if-other-account"
    });
  }

  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function") {
    return accounts;
  }

  function buildAccountDescriptor(id, label, stableSubjectKey, origin) {
    origin = origin || "opencode";
    var d = {
      id: id,
      origin: origin,
      isActive: true,
      name: label,
      sourceRef: origin + "-auth:" + id
    };
    if (stableSubjectKey && typeof stableSubjectKey === "string") {
      d.stableSubjectKey = stableSubjectKey;
    }
    return d;
  }

  var opencodeRouteCounter = 0;
  var usedRouteIds = {};

  for (var bi = 0; bi < accounts.length; bi++) {
    if (accounts[bi] && isNonEmptyString(accounts[bi].id)) {
      usedRouteIds[accounts[bi].id] = true;
    }
  }

  function reserveRouteId(preferred) {
    if (isNonEmptyString(preferred) && !usedRouteIds[preferred]) {
      usedRouteIds[preferred] = true;
      return preferred;
    }
    return nextRouteId();
  }

  function nextRouteId() {
    var id;
    do {
      id = "opencode-" + String(opencodeRouteCounter);
      opencodeRouteCounter += 1;
    } while (usedRouteIds[id]);
    usedRouteIds[id] = true;
    return id;
  }

  function pushErrorRoute(routeId, message, label) {
    routes[routeId] = { type: "error", error: message };
    accounts.push(buildAccountDescriptor(routeId, label || routeId));
    logWarn(ctx, "codex override: " + message + " (account: " + routeId + ")");
  }

  function readJsonFile(path, missingState, kindLabel, emptyWhitespace) {
    var fileExists;
    try {
      if (typeof fs.exists === "function") {
        fileExists = fs.exists(path);
      } else {
        fileExists = null;
      }
    } catch (e) {
      return { kind: "error", error: "Failed to check " + kindLabel + " file: " + String(e) };
    }

    if (fileExists === false) {
      return { kind: missingState };
    }

    var text;
    try {
      text = fs.readText(path);
    } catch (e) {
      if (fileExists === null && String(e).toLowerCase().indexOf("file not found") !== -1) {
        return { kind: missingState };
      }
      return { kind: "error", error: "Failed to read " + kindLabel + " file: " + String(e) };
    }

    if (!isNonEmptyString(text) || (emptyWhitespace && !text.trim())) {
      return { kind: "empty" };
    }

    var doc;
    try {
      doc = parseJsonStrict(text);
    } catch (e) {
      return { kind: "error", error: "Invalid JSON in " + kindLabel + " file: " + String(e) };
    }

    if (!isPlainObject(doc)) {
      return { kind: "error", error: kindLabel + " file is not a valid JSON object" };
    }

    return { kind: "value", doc: doc };
  }

  function readAuthCredential(authPath) {
    var authResult = readJsonFile(authPath, "missing", "auth");
    if (authResult.kind !== "value") {
      if (authResult.kind === "missing" || authResult.kind === "empty") {
        return { error: "Auth file is missing or empty" };
      }
      return { error: authResult.error };
    }

    var block = authResult.doc[OPENAI_PROVIDER_KEY];
    if (block === undefined) {
      return { error: "Provider block has no access token" };
    }

    var parsed = parseCredentialObject(block);
    if (parsed.error) {
      return { error: parsed.error };
    }

    return {
      credential: parsed.credential,
      accountIdFromBlock: parsed.accountIdFromBlock
    };
  }

  function validateAccountsEntries(entries) {
    var activeCount = 0;
    var seenAccountIds = {};

    for (var vi = 0; vi < entries.length; vi++) {
      var entry = entries[vi];
      if (!isPlainObject(entry)) {
        continue;
      }

      if (entry.isActive === true) {
        activeCount += 1;
      }

      var aid = isNonEmptyString(entry.accountId) ? entry.accountId.trim() : "";
      if (!aid) {
        continue;
      }
      if (seenAccountIds[aid]) {
        return "Accounts configuration error: duplicate account name '" + aid + "'. Each accountId must be unique.";
      }
      seenAccountIds[aid] = true;
    }

    if (activeCount === 0) {
      return "Accounts configuration error: no active account selected. Mark exactly one account with isActive=true.";
    }
    if (activeCount > 1) {
      return "Accounts configuration error: multiple active accounts selected (" + activeCount + "). Mark exactly one account with isActive=true.";
    }

    return null;
  }

  function discoverLegacyAuthRoute(source, sourceIndex) {
    var authPath = source.authPath;
    var authResult = readJsonFile(authPath, "missing", "auth");
    if (authResult.kind === "missing" || authResult.kind === "empty") {
      return;
    }
    if (authResult.kind === "error") {
      var errorId = reserveRouteId("opencode-" + sourceIndex);
      pushErrorRoute(errorId, authResult.error, errorId);
      return;
    }

    var block = authResult.doc[OPENAI_PROVIDER_KEY];
    if (block === undefined) {
      return;
    }

    var parsed = parseCredentialObject(block);
    var routeId = reserveRouteId("opencode-" + sourceIndex);
    if (parsed.error) {
      pushErrorRoute(routeId, parsed.error, routeId);
      return;
    }

    var legacyAccountId = parsed.accountIdFromBlock || routeId;
    routes[routeId] = {
      path: authPath,
      providerKey: OPENAI_PROVIDER_KEY,
      accountId: parsed.accountIdFromBlock,
      credentialAccountId: parsed.accountIdFromBlock,
      credential: parsed.credential,
      type: "ready",
      persistFailed: false,
      readSource: "auth",
      persistSource: "auth"
    };
    accounts.push(buildAccountDescriptor(routeId, "OpenCode " + (accounts.length + 1), legacyAccountId));
  }

  for (var i = 0; i < OPENCODE_SOURCES.length; i++) {
    var source = OPENCODE_SOURCES[i];
    var authPath = source.authPath;
    var accountsPath = source.accountsPath;

    var accountsResult = readJsonFile(accountsPath, "missing", "accounts");

    if (accountsResult.kind === "missing" || accountsResult.kind === "empty") {
      discoverLegacyAuthRoute(source, i);
      continue;
    }

    if (accountsResult.kind === "error") {
      var parseErrorId = nextRouteId();
      pushErrorRoute(parseErrorId, accountsResult.error, parseErrorId);
      continue;
    }

    var providerEntries = accountsResult.doc[OPENAI_PROVIDER_KEY];
    if (providerEntries === undefined) {
      discoverLegacyAuthRoute(source, i);
      continue;
    }

    if (!Array.isArray(providerEntries)) {
      var badProviderId = nextRouteId();
      pushErrorRoute(
        badProviderId,
        "Accounts configuration error: '" + OPENAI_PROVIDER_KEY + "' must be a list of account entries.",
        badProviderId
      );
      continue;
    }

    var accountsValidationError = validateAccountsEntries(providerEntries);
    if (accountsValidationError) {
      var validationErrorId = reserveRouteId("opencode-" + i);
      pushErrorRoute(validationErrorId, accountsValidationError, validationErrorId);
      continue;
    }

    for (var j = 0; j < providerEntries.length; j++) {
      var entry = providerEntries[j];

      if (!isPlainObject(entry)) {
        var routeId = nextRouteId();
        pushErrorRoute(routeId, "Invalid account entry at index " + j, routeId);
        continue;
      }

      var declaredAccountId = isNonEmptyString(entry.accountId) ? entry.accountId.trim() : "";
      if (!declaredAccountId) {
        var missingAccountIdRoute = nextRouteId();
        pushErrorRoute(
          missingAccountIdRoute,
          "Invalid account entry at index " + j + ": accountId is required",
          missingAccountIdRoute
        );
        continue;
      }

      var routeId = reserveRouteId(declaredAccountId);

      var isActive = entry.isActive === true;
      var parsed;

      if (isActive) {
        parsed = readAuthCredential(authPath);
        if (parsed.error) {
          pushErrorRoute(routeId, parsed.error, declaredAccountId);
          continue;
        }
      } else {
        parsed = parseCredentialObject(entry.data);
        if (parsed.error) {
          pushErrorRoute(routeId, parsed.error, declaredAccountId);
          continue;
        }
      }

      routes[routeId] = {
        path: authPath,
        accountsPath: accountsPath,
        providerKey: OPENAI_PROVIDER_KEY,
        accountId: declaredAccountId,
        credentialAccountId: isActive ? parsed.accountIdFromBlock : "",
        credential: parsed.credential,
        type: "ready",
        persistFailed: false,
        readSource: isActive ? "auth" : "accounts",
        persistSource: isActive ? "auth" : "accounts",
        accountsIndex: j
      };

      accounts.push(buildAccountDescriptor(routeId, declaredAccountId, declaredAccountId));
      accounts[accounts.length - 1].isActive = isActive;
    }
  }

  var piResult;
  try {
    piResult = fs.exists(PI_AUTH_PATH) ? fs.withAuthFileLock(PI_AUTH_PATH, function () {
      return readJsonFile(PI_AUTH_PATH, "missing", "Pi auth", true);
    }) : { kind: "missing" };
  } catch (_) {
    piResult = { kind: "error" };
  }
  if (piResult.kind === "error" || (piResult.kind === "value" && piResult.doc[PI_PROVIDER_KEY] !== undefined)) {
    var piIndex = 0;
    while (usedRouteIds["pi-" + piIndex]) piIndex++;
    var piId = "pi-" + piIndex;
    var parsedPi = piResult.kind === "value" ? parseCredentialObject(piResult.doc[PI_PROVIDER_KEY], "pi") : { error: "Failed to read or parse Pi auth.json." };
    routes[piId] = parsedPi.error ? { type: "error", error: parsedPi.error } : {
      origin: "pi", path: PI_AUTH_PATH, providerKey: PI_PROVIDER_KEY,
      accountId: parsedPi.accountIdFromBlock, credentialAccountId: parsedPi.accountIdFromBlock,
      credential: parsedPi.credential, type: "ready", persistFailed: false,
      readSource: "auth", persistSource: "pi"
    };
    accounts.push(buildAccountDescriptor(piId, "Pi", parsedPi.accountIdFromBlock, "pi"));
  }
  if (ctx.host.claustrum) {
    try {
      var entries = JSON.parse(ctx.host.claustrum.discoverAccounts());
      for (var vi = 0; vi < entries.length; vi++) {
        var vault = entries[vi];
        var vaultId = "claustrum:" + vault.credentialId;
        routes[vaultId] = { origin: "claustrum", credentialId: vault.credentialId, accountId: vault.accountId, type: "ready" };
        accounts.push(buildAccountDescriptor(vaultId, vault.name, vault.accountId, "claustrum"));
      }
    } catch (error) {
      routes["claustrum-error"] = { type: "error", error: String(error) };
      accounts.push(buildAccountDescriptor("claustrum-error", "Claustrum", null, "claustrum"));
    }
  }
  return accounts;
}

// ── AST Patch implementations (direct callbacks) ──────────────────
// Each callback receives (original, ...args) and returns the result
// directly — no factory/handler wrapping.

function patchLoadAuthFromProviderAccount(originalLoadAuth, ctx) {
  var accountId = ctx && ctx.account && ctx.account.id;

  if (!accountId || accountId === "default") {
    return originalLoadAuth(ctx);
  }

  var route = routes[accountId];
  if (!route) {
    logWarn(ctx, "codex override: unknown account route for " + String(accountId));
    throw "Unknown account: " + accountId;
  }

  if (route.type === "error") {
    logWarn(ctx, "codex override: route error for " + String(accountId) + ": " + route.error);
    throw route.error;
  }

  if (route.persistFailed) {
    throw "Token persistence failed for account " + accountId;
  }

  if (route.origin === "claustrum") readVaultCredential(ctx, route);
  return buildAuthStateFromCredential(route.credential, route);
}

function readVaultCredential(ctx, route) {
  var credential;
  try {
    credential = JSON.parse(ctx.host.claustrum.getCredential(route.credentialId));
  } catch (error) {
    throw String(error);
  }
  route.version = credential.recordVersion;
  route.accountId = credential.accountId;
  route.credential = { access_token: credential.accessToken, refresh_token: "", expiresAt: credential.expiresAt };
  return route.credential;
}

function patchSaveAuth(originalSaveAuth, ctx, authState) {
  var accountId = ctx && ctx.account && ctx.account.id;

  if (!accountId || accountId === "default") {
    return originalSaveAuth(ctx, authState);
  }

  var route = routes[accountId];
  if (!route) {
    logWarn(ctx, "codex override: unknown account route for " + String(accountId));
    throw "Unknown account: " + accountId;
  }

  if (route.type === "error") {
    logWarn(ctx, "codex override: route error for " + String(accountId) + ": " + route.error);
    throw route.error;
  }

  if (route.persistFailed) {
    throw "Token persistence failed for account " + accountId;
  }

  if (route.origin === "claustrum") throw "Claustrum owns credential persistence.";
  var tokens = authState && authState.auth && authState.auth.tokens;
  if (!tokens) return false;

  var newTokens = {};
  if (isNonEmptyString(tokens.access_token)) {
    newTokens.access_token = tokens.access_token;
  }
  if (isNonEmptyString(tokens.refresh_token)) {
    newTokens.refresh_token = tokens.refresh_token;
  }

  if (route.origin === "pi") newTokens.expiresAt = authState.expiresAt;
  var saved = persistRouteTokens(ctx, route, newTokens);
  if (!saved) {
    route.persistFailed = true;
    logWarn(ctx, "codex override: failed to persist auth for account " + accountId);
  } else {
    if (newTokens.access_token) route.credential.access_token = newTokens.access_token;
    if (newTokens.refresh_token) route.credential.refresh_token = newTokens.refresh_token;
    if (route.origin === "pi") route.credential.expiresAt = newTokens.expiresAt;
    route.persistFailed = false;
  }
  return saved;
}

function patchRefreshToken(originalRefreshToken, ctx, authState) {
  var accountId = ctx && ctx.account && ctx.account.id;

  if (!accountId || accountId === "default") {
    return originalRefreshToken(ctx, authState);
  }

  var route = routes[accountId];
  if (!route) {
    logWarn(ctx, "codex override: unknown account route for " + String(accountId));
    throw "Unknown account: " + accountId;
  }

  if (route.type === "error") {
    logWarn(ctx, "codex override: route error for " + String(accountId) + ": " + route.error);
    throw route.error;
  }

  if (route.persistFailed) {
    throw "Token persistence failed for account " + accountId;
  }

  if (route.origin === "claustrum") {
    var previousVersion = route.version;
    readVaultCredential(ctx, route);
    if (route.version <= previousVersion) {
      throw "Claustrum returned no newer credential after authentication failure; retry on the next refresh.";
    }
    var current = buildAuthStateFromCredential(route.credential, route);
    authState.auth = current.auth;
    authState.expiresAt = current.expiresAt;
    return current.auth.tokens.access_token;
  }
  if (route.origin === "pi") {
    return ctx.host.fs.withAuthFileLock(route.path, function () {
      var scoped = Object.create(ctx);
      var util = Object.create(ctx.util);
      util.request = function (request) {
        var response = ctx.util.request(request);
        if (response.status >= 200 && response.status < 300) {
          var body = ctx.util.tryParseJson(response.bodyText);
          if (!body || typeof body.expires_in !== "number" || !Number.isFinite(body.expires_in) || body.expires_in <= 0) {
            throw "Invalid Pi openai-codex OAuth refresh expiry.";
          }
          authState.expiresAt = Date.now() + body.expires_in * 1000;
        }
        return response;
      };
      Object.defineProperty(scoped, "util", { value: util });
      return refreshRouteToken(originalRefreshToken, scoped, authState, route);
    });
  }
  return refreshRouteToken(originalRefreshToken, ctx, authState, route);
}

function refreshRouteToken(originalRefreshToken, ctx, authState, route) {
  var accountId = ctx.account.id;
  var priorToken = route.credential && route.credential.access_token;

  var reloadedCredential = reloadCredentialFromRoute(ctx, route);
  if (!reloadedCredential) {
    logWarn(ctx, "codex override: failed to reload credentials for account " + String(accountId));
    throw "Failed to reload auth file for account " + accountId;
  }

  var currentAccessToken = isNonEmptyString(reloadedCredential.access_token)
    ? reloadedCredential.access_token.trim()
    : "";

  if (route.origin === "pi") {
    route.selected = { access: reloadedCredential.access_token, refresh: reloadedCredential.refresh_token, expires: reloadedCredential.expiresAt };
  }
  if (isNonEmptyString(currentAccessToken) && currentAccessToken !== priorToken &&
      (route.origin !== "pi" || reloadedCredential.expiresAt > Date.now() + 300000)) {
    route.credential = reloadedCredential;
    authState.expiresAt = reloadedCredential.expiresAt;
    if (isNonEmptyString(reloadedCredential.refresh_token)) {
      route.credential.refresh_token = reloadedCredential.refresh_token;
    }
    if (authState && authState.auth && authState.auth.tokens) {
      authState.auth.tokens.access_token = currentAccessToken;
      if (isNonEmptyString(reloadedCredential.refresh_token)) {
        authState.auth.tokens.refresh_token = reloadedCredential.refresh_token;
      }
    }
    return currentAccessToken;
  }

  if (route.origin === "pi") {
    route.credential = reloadedCredential;
    authState.auth.tokens.access_token = reloadedCredential.access_token;
    authState.auth.tokens.refresh_token = reloadedCredential.refresh_token;
  }
  var upstreamRefreshResult = originalRefreshToken(ctx, authState);

  if (authState && authState.auth && authState.auth.tokens) {
    var upstreamAccess = authState.auth.tokens.access_token;
    if (isNonEmptyString(upstreamAccess)) {
      route.credential.access_token = upstreamAccess;
    }
    var upstreamRefresh = authState.auth.tokens.refresh_token;
    if (isNonEmptyString(upstreamRefresh)) {
      route.credential.refresh_token = upstreamRefresh;
    }
  }

  if (route.persistFailed) {
    throw "Token refresh succeeded but persistence failed for account " + accountId;
  }

  return upstreamRefreshResult;
}

function patchIsExtraAccountInstance(original, ctx) {
  var id = ctx && ctx.account && ctx.account.id;
  return id && id !== "default" ? true : original(ctx);
}

function patchNeedsRefresh(original, ctx, auth, nowMs) {
  var route = routes[ctx.account.id];
  if (route && route.origin === "claustrum") return false;
  return route && route.origin === "pi" ? route.credential.expiresAt <= nowMs + 300000 : original(ctx, auth, nowMs);
}

function patchQueryTokenUsage(original, ctx) {
  var route = routes[ctx.account.id];
  // Native logs cannot be attributed to externally managed accounts.
  return route && (route.origin === "pi" || route.origin === "claustrum") ? { status: "no_runner", data: null } : original(ctx);
}

function patchReloadAuthState(original, ctx, authState) {
  var vaultRoute = routes[ctx.account.id];
  if (vaultRoute && vaultRoute.origin === "claustrum") return { status: "unchanged", authState: authState };
  if (!authState || (authState.source !== "opencode" && authState.source !== "pi")) return original(ctx, authState);
  var route = routes[ctx.account.id];
  if (route.origin === "pi") {
    return ctx.host.fs.withAuthFileLock(route.path, function () {
      var result = reloadRouteState(ctx, authState, route);
      if (route.credential.expiresAt <= Date.now() + 300000) {
        // Native treats "changed" as usable without refresh, even after HTTP 401.
        Object.assign(authState.auth.tokens, result.authState.auth.tokens);
        authState.expiresAt = route.credential.expiresAt;
        return { status: "unchanged", authState: authState };
      }
      return result;
    });
  }
  return reloadRouteState(ctx, authState, route);
}

function reloadRouteState(ctx, authState, route) {
  var credential = reloadCredentialFromRoute(ctx, route);
  if (!credential) throw "Failed to reload auth file for account " + ctx.account.id;
  var tokens = authState.auth.tokens;
  if (credential.access_token === tokens.access_token && credential.refresh_token === tokens.refresh_token) {
    if (route.origin === "pi") {
      route.credential = credential;
      authState.expiresAt = credential.expiresAt;
    }
    return { status: "unchanged", authState: authState };
  }
  route.credential = credential;
  return { status: "changed", authState: buildAuthStateFromCredential(credential, route) };
}

// Native reactive refresh retries with the new token without updating its local
// accessToken. Bind the optional detail GET to the successful usage request, not
// to that stale local variable, and never carry credentials across candidates.
var probeFrame = null;
function patchProbeWithAuthState(original, ctx, authState) {
  var previous = probeFrame;
  probeFrame = { successfulUsage: null };
  try {
    return original(ctx, authState);
  } finally {
    probeFrame = previous;
  }
}

function patchFetchUsage(original, ctx, token, accountId) {
  var route = routes[ctx.account.id];
  if (route && route.origin === "claustrum") accountId = route.accountId;
  var response = original(ctx, token, accountId);
  if (route && route.origin === "claustrum" && response.status === 401) {
    try {
      ctx.host.claustrum.reportAuthFailure(route.credentialId, route.version, response.status);
    } catch (_) {
      logWarn(ctx, "Failed to report provider authentication failure to Claustrum.");
    }
  }
  if (probeFrame && response && response.status >= 200 && response.status < 300) {
    probeFrame.successfulUsage = { token: token, accountId: accountId };
  }
  return response;
}

function patchFetchResetCredits(original, ctx, token, accountId) {
  var usage = probeFrame && probeFrame.successfulUsage;
  return usage ? original(ctx, usage.token, usage.accountId) : original(ctx, token, accountId);
}

// ── File persistence helpers ──────────────────────────────────────

function readProviderBlock(ctx, path, providerKey) {
  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function") return null;

  var text;
  try {
    text = fs.readText(path);
  } catch (_) {
    return null;
  }

  if (!isNonEmptyString(text)) return null;

  var doc;
  try {
    doc = JSON.parse(text);
  } catch (_) {
    return null;
  }

  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;

  var block = doc[providerKey];
  if (!block || typeof block !== "object" || Array.isArray(block)) return null;

  return block;
}

function readAccountsEntry(ctx, path, providerKey, index) {
  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function") return null;

  var text;
  try {
    text = fs.readText(path);
  } catch (_) {
    return null;
  }

  if (!isNonEmptyString(text)) return null;

  var doc;
  try {
    doc = JSON.parse(text);
  } catch (_) {
    return null;
  }

  if (!isPlainObject(doc)) return null;

  var providerEntries = doc[providerKey];
  if (!Array.isArray(providerEntries)) return null;
  if (index < 0 || index >= providerEntries.length) return null;

  var entry = providerEntries[index];
  if (!isPlainObject(entry)) return null;

  return entry;
}

function reloadCredentialFromRoute(ctx, route) {
  if (route.readSource === "accounts") {
    var entry = readAccountsEntry(ctx, route.accountsPath, route.providerKey, route.accountsIndex);
    if (!entry) return null;
    if (!isNonEmptyString(entry.accountId) || entry.accountId.trim() !== route.accountId || entry.isActive === true) {
      throw "Token conflict. Run `codex` to log in again.";
    }
    var parsedData = parseCredentialObject(entry.data);
    if (parsedData.error) {
      return null;
    }
    return parsedData.credential;
  }

  if (route.accountsPath) {
    var active = readAccountsEntry(ctx, route.accountsPath, route.providerKey, route.accountsIndex);
    if (!active || !isNonEmptyString(active.accountId) || active.accountId.trim() !== route.accountId || active.isActive !== true) {
      throw "Token conflict. Run `codex` to log in again.";
    }
  }
  var block = readProviderBlock(ctx, route.path, route.providerKey);
  var parsedBlock = parseCredentialObject(block, route.origin);
  if (parsedBlock.error) {
    return null;
  }
  if (route.credentialAccountId && parsedBlock.accountIdFromBlock !== route.credentialAccountId) {
    throw "Token conflict. Run `codex` to log in again.";
  }
  return parsedBlock.credential;
}

function persistToAuthFile(ctx, path, providerKey, tokens, credentialAccountId) {
  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function" || typeof fs.writeText !== "function") {
    return false;
  }

  var text;
  try {
    text = fs.readText(path);
  } catch (_) {
    return false;
  }

  if (!isNonEmptyString(text)) return false;

  var doc;
  try {
    doc = JSON.parse(text);
  } catch (_) {
    return false;
  }

  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return false;

  var block = doc[providerKey];
  if (!block || typeof block !== "object" || Array.isArray(block)) {
    return false;
  }

  if (credentialAccountId && (!isNonEmptyString(block.accountId) || block.accountId.trim() !== credentialAccountId)) return false;

  if (isNonEmptyString(tokens.access_token)) {
    block.access = tokens.access_token;
  }
  if (isNonEmptyString(tokens.refresh_token)) {
    block.refresh = tokens.refresh_token;
  }
  block.type = "oauth";
  if (typeof block.expires !== "number") {
    block.expires = 0;
  }

  doc[providerKey] = block;

  try {
    fs.writeText(path, JSON.stringify(doc, null, 2));
    return true;
  } catch (_) {
    return false;
  }
}

function persistToAccountsFile(ctx, path, providerKey, index, tokens, declaredAccountId) {
  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function" || typeof fs.writeText !== "function") {
    return false;
  }

  var text;
  try {
    text = fs.readText(path);
  } catch (_) {
    return false;
  }

  if (!isNonEmptyString(text)) return false;

  var doc;
  try {
    doc = JSON.parse(text);
  } catch (_) {
    return false;
  }

  if (!isPlainObject(doc)) return false;

  var providerEntries = doc[providerKey];
  if (!Array.isArray(providerEntries)) return false;
  if (index < 0 || index >= providerEntries.length) return false;

  var entry = providerEntries[index];
  if (!isPlainObject(entry)) return false;
  if (!isNonEmptyString(entry.accountId) || entry.accountId.trim() !== declaredAccountId || entry.isActive === true) return false;

  if (!isPlainObject(entry.data)) {
    entry.data = {};
  }

  if (isNonEmptyString(tokens.access_token)) {
    entry.data.access = tokens.access_token;
  }
  if (isNonEmptyString(tokens.refresh_token)) {
    entry.data.refresh = tokens.refresh_token;
  }
  entry.data.type = "oauth";
  if (typeof entry.data.expires !== "number") {
    entry.data.expires = 0;
  }
  if (isNonEmptyString(declaredAccountId)) {
    entry.data.accountId = declaredAccountId;
  }

  providerEntries[index] = entry;
  doc[providerKey] = providerEntries;

  try {
    fs.writeText(path, JSON.stringify(doc, null, 2));
    return true;
  } catch (_) {
    return false;
  }
}

function persistPiTokens(ctx, route, tokens) {
  try {
    var doc = JSON.parse(ctx.host.fs.readText(route.path));
    var block = doc[route.providerKey];
    var parsed = parseCredentialObject(block, "pi");
    if (parsed.error || parsed.accountIdFromBlock !== route.credentialAccountId ||
        block.access.trim() !== route.selected.access || block.refresh.trim() !== route.selected.refresh || block.expires !== route.selected.expires) return false;
    if (typeof tokens.expiresAt !== "number" || !Number.isFinite(tokens.expiresAt) || tokens.expiresAt < 0) return false;
    block.access = tokens.access_token;
    if (isNonEmptyString(tokens.refresh_token)) block.refresh = tokens.refresh_token;
    block.expires = tokens.expiresAt;
    ctx.host.fs.writeText(route.path, JSON.stringify(doc));
    route.selected = { access: block.access, refresh: block.refresh, expires: block.expires };
    return true;
  } catch (_) {
    return false;
  }
}

function persistRouteTokens(ctx, route, tokens) {
  if (route.persistSource === "pi") return persistPiTokens(ctx, route, tokens);
  if (route.persistSource === "accounts") {
    return persistToAccountsFile(
      ctx,
      route.accountsPath,
      route.providerKey,
      route.accountsIndex,
      tokens,
      route.accountId
    );
  }

  if (route.accountsPath) {
    var active = readAccountsEntry(ctx, route.accountsPath, route.providerKey, route.accountsIndex);
    if (!active || !isNonEmptyString(active.accountId) || active.accountId.trim() !== route.accountId || active.isActive !== true) return false;
  }
  return persistToAuthFile(ctx, route.path, route.providerKey, tokens, route.credentialAccountId);
}

// ── Subscribe to candidate paths ─────────────────────────────────
for (var si = 0; si < OPENCODE_SOURCES.length; si++) {
  globalThis.__openusage_ctx.host.fs.subscribeFile(OPENCODE_SOURCES[si].authPath);
  globalThis.__openusage_ctx.host.fs.subscribeFile(OPENCODE_SOURCES[si].accountsPath);
}

globalThis.__openusage_ctx.host.fs.subscribeFile(PI_AUTH_PATH);
globalThis.patchNeedsRefresh = patchNeedsRefresh;
globalThis.patchQueryTokenUsage = patchQueryTokenUsage;
globalThis.patchDiscoverAccounts = discoverAccounts;
globalThis.patchIsExtraAccountInstance = patchIsExtraAccountInstance;
globalThis.patchReloadAuthState = patchReloadAuthState;
globalThis.patchSaveAuth = patchSaveAuth;
globalThis.patchRefreshToken = patchRefreshToken;
globalThis.patchProbeWithAuthState = patchProbeWithAuthState;
globalThis.patchFetchUsage = patchFetchUsage;
globalThis.patchFetchResetCredits = patchFetchResetCredits;
return patchLoadAuthFromProviderAccount;
})();

var patchIsExtraAccountInstance = (globalThis.patchIsExtraAccountInstance);
var patchReloadAuthState = (globalThis.patchReloadAuthState);
var patchSaveAuth = (globalThis.patchSaveAuth);
var patchRefreshToken = (globalThis.patchRefreshToken);
var patchProbeWithAuthState = (globalThis.patchProbeWithAuthState);
var patchFetchUsage = (globalThis.patchFetchUsage);
var patchFetchResetCredits = (globalThis.patchFetchResetCredits);
var patchNeedsRefresh = (globalThis.patchNeedsRefresh);
var patchQueryTokenUsage = (globalThis.patchQueryTokenUsage);
