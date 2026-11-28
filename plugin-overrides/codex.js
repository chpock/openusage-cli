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
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
    { target: "prepareAccount", with: "patchPrepareAccount", mode: "replace" }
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
var PI_ACCOUNTS_PATH = "~/.pi/agent/accounts.json";
var PI_PROVIDER_KEY = "openai-codex";
var PI_ACCOUNTS_ERROR_REF = "pi:accounts-error";

function piAccountPreparationRef(accountId) {
  return "pi:account:" + JSON.stringify(accountId);
}

function readPiAccounts(ctx) {
  var file = selectedReadJsonFile(ctx, PI_ACCOUNTS_PATH, "missing", "Pi accounts", true);
  if (file.kind === "error") throw "Failed to read or parse Pi accounts.json.";
  return file.kind === "value" ? file.doc : {};
}

function piAccountEntries(doc) {
  var entries = doc[PI_PROVIDER_KEY];
  if (entries === undefined) return null;
  if (!Array.isArray(entries)) throw "Pi accounts.json: '" + PI_PROVIDER_KEY + "' must be a list of account entries.";
  for (var entry of entries) {
    if (!isPlainObject(entry) || !isNonEmptyString(entry.accountId) ||
        !entry.accountId.isWellFormed() || /^[\s\u0085]*$/.test(entry.accountId) ||
        (entry.isActive !== undefined && typeof entry.isActive !== "boolean")) {
      throw "Pi accounts.json: each entry needs a nonblank accountId with valid Unicode and a boolean isActive when present.";
    }
  }
  var error = validateSelectedAccountsEntries(entries);
  if (error) throw "Pi accounts.json: " + error;
  return entries;
}

function withPiRouteLocks(ctx, route, operation) {
  var fs = ctx.host.fs;
  if (route.readSource === "auth") {
    // Keep account selection (including the absence of a list) and the active credential stable.
    return fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      return fs.withAuthFileLock(PI_AUTH_PATH, operation);
    });
  }
  return fs.withAuthFileLock(route.path, operation);
}

function readPiRouteBlock(ctx, route) {
  var doc = readPiAccounts(ctx);
  var entries = piAccountEntries(doc);
  if (route.piListId === undefined) {
    if (entries !== null) throw "Pi Codex account list appeared after discovery.";
  } else {
    var entry = entries && entries.find(function (candidate) {
      return candidate.accountId.trim() === route.piListId;
    });
    if (!entry || (entry.isActive === true) !== (route.readSource === "auth")) {
      throw "Selected Pi Codex account is no longer available in the same file.";
    }
    if (route.readSource === "accounts") return { doc: doc, block: entry.data };
  }
  var file = selectedReadJsonFile(ctx, PI_AUTH_PATH, "missing", "Pi auth", true);
  if (file.kind !== "value" || file.doc[PI_PROVIDER_KEY] === undefined) {
    throw "Pi Codex credentials in auth.json are unavailable.";
  }
  return { doc: file.doc, block: file.doc[PI_PROVIDER_KEY] };
}

function nativePreparationRef(id) {
  return "native:" + JSON.stringify(id);
}

function tagNativeDescriptor(descriptor) {
  if (!isPlainObject(descriptor)) return descriptor;
  var tagged = Object.assign({}, descriptor);
  if (tagged.origin === undefined || tagged.origin === null) tagged.origin = "native";
  if (tagged.origin === "native") tagged.preparationRef = nativePreparationRef(tagged.id);
  return tagged;
}

function opencodeLegacyPreparationRef(sourceIndex) {
  return "opencode:" + String(sourceIndex) + ":legacy";
}

function opencodeAccountPreparationRef(sourceIndex, accountId) {
  return "opencode:" + String(sourceIndex) + ":account:" + JSON.stringify(accountId);
}

function opencodeSourceErrorPreparationRef(sourceIndex) {
  return "opencode:" + String(sourceIndex) + ":source-error";
}

function selectedReadJsonFile(ctx, path, missingState, kindLabel, emptyWhitespace) {
  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function") return { kind: "error", error: "Filesystem API unavailable" };
  var fileExists;
  try {
    fileExists = typeof fs.exists === "function" ? fs.exists(path) : null;
  } catch (error) {
    return { kind: "error", error: "Failed to check " + kindLabel + " file: " + String(error) };
  }
  if (fileExists === false) return { kind: missingState };
  var text;
  try {
    text = fs.readText(path);
  } catch (error) {
    if (fileExists === null && String(error).toLowerCase().indexOf("file not found") !== -1) return { kind: missingState };
    return { kind: "error", error: "Failed to read " + kindLabel + " file: " + String(error) };
  }
  if (!isNonEmptyString(text) || (emptyWhitespace && !text.trim())) return { kind: "empty" };
  var doc;
  try {
    doc = parseJsonStrict(text);
  } catch (error) {
    return { kind: "error", error: "Invalid JSON in " + kindLabel + " file: " + String(error) };
  }
  if (!isPlainObject(doc)) return { kind: "error", error: kindLabel + " file is not a valid JSON object" };
  return { kind: "value", doc: doc };
}

function selectedReadAuthCredential(ctx, authPath) {
  var authResult = selectedReadJsonFile(ctx, authPath, "missing", "auth");
  if (authResult.kind !== "value") {
    if (authResult.kind === "missing" || authResult.kind === "empty") return { error: "Auth file is missing or empty" };
    return { error: authResult.error };
  }
  var block = authResult.doc[OPENAI_PROVIDER_KEY];
  if (block === undefined) return { error: "Provider block has no access token" };
  var parsed = parseCredentialObject(block);
  if (parsed.error) return { error: parsed.error };
  return { credential: parsed.credential, accountIdFromBlock: parsed.accountIdFromBlock };
}

function validateSelectedAccountsEntries(entries) {
  var activeCount = 0;
  var seenAccountIds = Object.create(null);
  for (var index = 0; index < entries.length; index++) {
    var entry = entries[index];
    if (!isPlainObject(entry)) continue;
    if (entry.isActive === true) activeCount++;
    var accountId = isNonEmptyString(entry.accountId) ? entry.accountId.trim() : "";
    if (!accountId) continue;
    if (seenAccountIds[accountId]) return "Accounts configuration error: duplicate account name '" + accountId + "'. Each accountId must be unique.";
    seenAccountIds[accountId] = true;
  }
  if (activeCount === 0) return "Accounts configuration error: no active account selected. Mark exactly one account with isActive=true.";
  if (activeCount > 1) return "Accounts configuration error: multiple active accounts selected (" + activeCount + "). Mark exactly one account with isActive=true.";
  return null;
}

function preparedRouteDescriptor(id, name, stableSubjectKey, origin, preparationRef, isActive) {
  var descriptor = {
    id: id, origin: origin, isActive: isActive, name: name,
    sourceRef: origin + "-auth:" + id, preparationRef: preparationRef
  };
  if (stableSubjectKey && typeof stableSubjectKey === "string") descriptor.stableSubjectKey = stableSubjectKey;
  return descriptor;
}

function validateRouteDescriptor(descriptor, id, origin, stableSubjectKey, preparationRef) {
  return descriptor.id === id && descriptor.origin === origin &&
    descriptor.sourceRef === origin + "-auth:" + id &&
    descriptor.stableSubjectKey === stableSubjectKey && descriptor.preparationRef === preparationRef;
}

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
          accounts.push(tagNativeDescriptor(origAccounts[oi]));
        }
      }
    } catch (_) {}
  } else {
    accounts.push({
      id: "default",
      origin: "native",
      preparationRef: nativePreparationRef("default"),
      errorPolicy: "hide-if-other-account"
    });
  }

  var fs = ctx && ctx.host && ctx.host.fs;
  if (!fs || typeof fs.readText !== "function") {
    return accounts;
  }

  function buildAccountDescriptor(id, label, stableSubjectKey, origin, preparationRef) {
    origin = origin || "opencode";
    var d = {
      id: id,
      origin: origin,
      isActive: true,
      name: label,
      sourceRef: origin + "-auth:" + id
    };
    if (stableSubjectKey && typeof stableSubjectKey === "string") d.stableSubjectKey = stableSubjectKey;
    if (preparationRef !== undefined) d.preparationRef = preparationRef;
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

  function pushErrorRoute(routeId, message, label, preparationRef) {
    routes[routeId] = { type: "error", error: message };
    accounts.push(buildAccountDescriptor(routeId, label || routeId, undefined, "opencode", preparationRef));
    logWarn(ctx, "codex override: " + message + " (account: " + routeId + ")");
  }


  function discoverLegacyAuthRoute(source, sourceIndex) {
    var authPath = source.authPath;
    var authResult = selectedReadJsonFile(ctx, authPath, "missing", "auth");
    if (authResult.kind === "missing" || authResult.kind === "empty") {
      return;
    }
    if (authResult.kind === "error") {
      var errorId = reserveRouteId("opencode-" + sourceIndex);
      pushErrorRoute(errorId, authResult.error, errorId, opencodeLegacyPreparationRef(sourceIndex));
      return;
    }

    var block = authResult.doc[OPENAI_PROVIDER_KEY];
    if (block === undefined) {
      return;
    }

    var parsed = parseCredentialObject(block);
    var routeId = reserveRouteId("opencode-" + sourceIndex);
    if (parsed.error) {
      pushErrorRoute(routeId, parsed.error, routeId, opencodeLegacyPreparationRef(sourceIndex));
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
    accounts.push(buildAccountDescriptor(routeId, "OpenCode " + (accounts.length + 1), legacyAccountId, "opencode", opencodeLegacyPreparationRef(sourceIndex)));
  }

  for (var i = 0; i < OPENCODE_SOURCES.length; i++) {
    var source = OPENCODE_SOURCES[i];
    var authPath = source.authPath;
    var accountsPath = source.accountsPath;

    var accountsResult = selectedReadJsonFile(ctx, accountsPath, "missing", "accounts");

    if (accountsResult.kind === "missing" || accountsResult.kind === "empty") {
      discoverLegacyAuthRoute(source, i);
      continue;
    }

    if (accountsResult.kind === "error") {
      var parseErrorId = nextRouteId();
      pushErrorRoute(parseErrorId, accountsResult.error, parseErrorId, opencodeSourceErrorPreparationRef(i));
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
        badProviderId,
        opencodeSourceErrorPreparationRef(i)
      );
      continue;
    }

    var accountsValidationError = validateSelectedAccountsEntries(providerEntries);
    if (accountsValidationError) {
      var validationErrorId = reserveRouteId("opencode-" + i);
      pushErrorRoute(validationErrorId, accountsValidationError, validationErrorId, opencodeSourceErrorPreparationRef(i));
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
        parsed = selectedReadAuthCredential(ctx, authPath);
        if (parsed.error) {
          pushErrorRoute(routeId, parsed.error, declaredAccountId, opencodeAccountPreparationRef(i, declaredAccountId));
          continue;
        }
      } else {
        parsed = parseCredentialObject(entry.data);
        if (parsed.error) {
          pushErrorRoute(routeId, parsed.error, declaredAccountId, opencodeAccountPreparationRef(i, declaredAccountId));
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

      accounts.push(buildAccountDescriptor(routeId, declaredAccountId, declaredAccountId, "opencode", opencodeAccountPreparationRef(i, declaredAccountId)));
      accounts[accounts.length - 1].isActive = isActive;
    }
  }

  function reservePiId(preferred) {
    var id = preferred;
    if (!id || usedRouteIds[id]) {
      var index = 0;
      do { id = "pi-" + index++; } while (usedRouteIds[id]);
    }
    usedRouteIds[id] = true;
    return id;
  }

  try {
    var piEntries = fs.exists(PI_ACCOUNTS_PATH) ? fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      return piAccountEntries(readPiAccounts(ctx));
    }) : null;
    if (piEntries !== null) {
      var piRouteIds = Object.create(null);
      var labels = piEntries.map(function (entry) { return entry.accountId.trim(); }).sort();
      for (var label of labels) piRouteIds[label] = reservePiId("pi:" + label);
      for (var piEntry of piEntries) {
        var declaredId = piEntry.accountId.trim();
        accounts.push(preparedRouteDescriptor(piRouteIds[declaredId], declaredId, declaredId,
          "pi", piAccountPreparationRef(declaredId), piEntry.isActive === true));
      }
    } else {
      var piResult;
      try {
        piResult = fs.exists(PI_AUTH_PATH) ? fs.withAuthFileLock(PI_AUTH_PATH, function () {
          return selectedReadJsonFile(ctx, PI_AUTH_PATH, "missing", "Pi auth", true);
        }) : { kind: "missing" };
      } catch (_) {
        piResult = { kind: "error" };
      }
      if (piResult.kind === "error" || (piResult.kind === "value" && piResult.doc[PI_PROVIDER_KEY] !== undefined)) {
        var piId = reservePiId();
        var parsedPi = piResult.kind === "value" ? parseCredentialObject(piResult.doc[PI_PROVIDER_KEY], "pi") : { error: "Failed to read or parse Pi auth.json." };
        routes[piId] = parsedPi.error ? { type: "error", error: parsedPi.error } : {
          origin: "pi", path: PI_AUTH_PATH, providerKey: PI_PROVIDER_KEY,
          accountId: parsedPi.accountIdFromBlock, credentialAccountId: parsedPi.accountIdFromBlock,
          credential: parsedPi.credential, type: "ready", persistFailed: false,
          readSource: "auth", persistSource: "pi"
        };
        accounts.push(buildAccountDescriptor(piId, "Pi", parsedPi.accountIdFromBlock, "pi", "pi:" + PI_PROVIDER_KEY));
      }
    }
  } catch (error) {
    var piErrorId = reservePiId();
    routes[piErrorId] = { type: "error", error: String(error) };
    accounts.push(buildAccountDescriptor(piErrorId, "Pi", undefined, "pi", PI_ACCOUNTS_ERROR_REF));
  }
  if (ctx.host.claustrum) {
    try {
      var entries = JSON.parse(ctx.host.claustrum.discoverAccounts());
      for (var vi = 0; vi < entries.length; vi++) {
        var vault = entries[vi];
        var vaultId = "claustrum:" + vault.credentialId;
        routes[vaultId] = { origin: "claustrum", credentialId: vault.credentialId, accountId: vault.accountId, type: "ready" };
        accounts.push(buildAccountDescriptor(vaultId, vault.name, vault.accountId, "claustrum", vault.credentialId));
      }
    } catch (error) {
      routes["claustrum-error"] = { type: "error", error: String(error) };
      accounts.push(buildAccountDescriptor("claustrum-error", "Claustrum", null, "claustrum"));
    }
  }
  return accounts;
}

function patchPrepareAccount(ctx, descriptor) {
  if (!isPlainObject(descriptor) || !isNonEmptyString(descriptor.id)) {
    throw "Invalid account preparation descriptor.";
  }
  var id = descriptor.id;
  delete routes[id];
  if (descriptor.origin === "claustrum" && id === "claustrum-error" &&
      (descriptor.preparationRef === undefined || descriptor.preparationRef === null)) {
    routes[id] = { type: "error", error: "Claustrum is unavailable." };
    return Object.assign({}, descriptor);
  }

  if (descriptor.origin === "native" && id === "default" &&
      descriptor.preparationRef === nativePreparationRef(id)) {
    return Object.assign({}, descriptor);
  }

  var preparationRef = descriptor.preparationRef;
  if (!isNonEmptyString(preparationRef)) {
    if (descriptor.origin === "opencode") throw "Invalid account entry in the OpenCode accounts configuration.";
    throw "Account has no valid preparation selector.";
  }

  for (var sourceErrorIndex = 0; sourceErrorIndex < OPENCODE_SOURCES.length; sourceErrorIndex++) {
    if (preparationRef !== opencodeSourceErrorPreparationRef(sourceErrorIndex)) continue;
    if (descriptor.origin !== "opencode" || descriptor.sourceRef !== "opencode-auth:" + id) {
      throw "OpenCode account routing metadata changed.";
    }
    var sourceErrorResult = selectedReadJsonFile(ctx, OPENCODE_SOURCES[sourceErrorIndex].accountsPath, "missing", "accounts");
    if (sourceErrorResult.kind === "error") throw sourceErrorResult.error;
    if (sourceErrorResult.kind === "value") {
      var sourceErrorEntries = sourceErrorResult.doc[OPENAI_PROVIDER_KEY];
      if (sourceErrorEntries !== undefined) {
        if (!Array.isArray(sourceErrorEntries)) {
          throw "Accounts configuration error: '" + OPENAI_PROVIDER_KEY + "' must be a list of account entries.";
        }
        var currentValidationError = validateSelectedAccountsEntries(sourceErrorEntries);
        if (currentValidationError) throw currentValidationError;
      }
    }
    throw "OpenCode account source error changed.";
  }

  for (var sourceIndex = 0; sourceIndex < OPENCODE_SOURCES.length; sourceIndex++) {
    var source = OPENCODE_SOURCES[sourceIndex];
    if (preparationRef === opencodeLegacyPreparationRef(sourceIndex)) {
      if (descriptor.origin !== "opencode" || descriptor.sourceRef !== "opencode-auth:" + id) {
        throw "OpenCode account routing metadata changed.";
      }
      var accountsResult = selectedReadJsonFile(ctx, source.accountsPath, "missing", "accounts");
      if (accountsResult.kind === "error") throw accountsResult.error;
      if (accountsResult.kind === "value" && accountsResult.doc[OPENAI_PROVIDER_KEY] !== undefined) {
        throw "OpenCode legacy account source changed.";
      }
      var legacy = selectedReadAuthCredential(ctx, source.authPath);
      if (legacy.error) throw legacy.error;
      var legacySubject = legacy.accountIdFromBlock || id;
      if (!validateRouteDescriptor(descriptor, id, "opencode", legacySubject, preparationRef)) {
        throw "OpenCode account identity changed.";
      }
      routes[id] = {
        path: source.authPath,
        providerKey: OPENAI_PROVIDER_KEY,
        accountId: legacy.accountIdFromBlock,
        credentialAccountId: legacy.accountIdFromBlock,
        credential: legacy.credential,
        type: "ready",
        persistFailed: false,
        readSource: "auth",
        persistSource: "auth"
      };
      return preparedRouteDescriptor(id, descriptor.name, legacySubject, "opencode", preparationRef, true);
    }

    var entryPrefix = "opencode:" + String(sourceIndex) + ":account:";
    if (preparationRef.indexOf(entryPrefix) !== 0) continue;
    var encodedAccountId = preparationRef.slice(entryPrefix.length);
    var declaredAccountId;
    try {
      declaredAccountId = JSON.parse(encodedAccountId);
    } catch (_) {
      throw "Invalid OpenCode account selector.";
    }
    if (!isNonEmptyString(declaredAccountId) || declaredAccountId.trim() !== declaredAccountId ||
        JSON.stringify(declaredAccountId) !== encodedAccountId || descriptor.origin !== "opencode" ||
        descriptor.sourceRef !== "opencode-auth:" + id ||
        (descriptor.stableSubjectKey != null && descriptor.stableSubjectKey !== declaredAccountId)) {
      throw "OpenCode account routing metadata changed.";
    }

    var selectedAccounts = selectedReadJsonFile(ctx, source.accountsPath, "missing", "accounts");
    if (selectedAccounts.kind !== "value") {
      throw selectedAccounts.error || "OpenCode accounts file is missing or empty.";
    }
    var entries = selectedAccounts.doc[OPENAI_PROVIDER_KEY];
    if (!Array.isArray(entries)) throw "OpenCode accounts configuration is no longer valid.";
    var accountsError = validateSelectedAccountsEntries(entries);
    if (accountsError) throw accountsError;
    var selectedEntry = null;
    var selectedIndex = -1;
    for (var entryIndex = 0; entryIndex < entries.length; entryIndex++) {
      var candidate = entries[entryIndex];
      if (isPlainObject(candidate) && isNonEmptyString(candidate.accountId) &&
          candidate.accountId.trim() === declaredAccountId) {
        if (selectedEntry !== null) throw "OpenCode account identifier is ambiguous.";
        selectedEntry = candidate;
        selectedIndex = entryIndex;
      }
    }
    if (!selectedEntry) throw "Selected OpenCode account is no longer available.";

    var isActive = selectedEntry.isActive === true;
    var selectedCredential = isActive
      ? selectedReadAuthCredential(ctx, source.authPath)
      : parseCredentialObject(selectedEntry.data);
    if (selectedCredential.error) throw selectedCredential.error;
    if (descriptor.stableSubjectKey !== declaredAccountId) throw "OpenCode account identity changed.";
    routes[id] = {
      path: source.authPath,
      accountsPath: source.accountsPath,
      providerKey: OPENAI_PROVIDER_KEY,
      accountId: declaredAccountId,
      credentialAccountId: isActive ? selectedCredential.accountIdFromBlock : "",
      credential: selectedCredential.credential,
      type: "ready",
      persistFailed: false,
      readSource: isActive ? "auth" : "accounts",
      persistSource: isActive ? "auth" : "accounts",
      accountsIndex: selectedIndex
    };
    return preparedRouteDescriptor(id, declaredAccountId, declaredAccountId, "opencode", preparationRef, isActive);
  }

  if (descriptor.origin === "pi" && preparationRef === PI_ACCOUNTS_ERROR_REF) {
    ctx.host.fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      piAccountEntries(readPiAccounts(ctx));
    });
    throw "Pi accounts.json changed since discovery.";
  }

  var piListId = descriptor.stableSubjectKey;
  if (descriptor.origin === "pi" && isNonEmptyString(piListId) &&
      preparationRef === piAccountPreparationRef(piListId)) {
    if (!validateRouteDescriptor(descriptor, id, "pi", piListId, preparationRef)) {
      throw "Pi account routing metadata changed.";
    }
    var active = descriptor.isActive;
    var route = {
      origin: "pi", path: active ? PI_AUTH_PATH : PI_ACCOUNTS_PATH, providerKey: PI_PROVIDER_KEY,
      piListId: piListId, type: "ready", persistFailed: false,
      readSource: active ? "auth" : "accounts", persistSource: "pi"
    };
    var parsed = withPiRouteLocks(ctx, route, function () {
      return parseCredentialObject(readPiRouteBlock(ctx, route).block, "pi");
    });
    if (parsed.error) throw parsed.error;
    route.accountId = parsed.accountIdFromBlock;
    route.credentialAccountId = parsed.accountIdFromBlock;
    route.credential = parsed.credential;
    routes[id] = route;
    return preparedRouteDescriptor(id, piListId, piListId, "pi", preparationRef, active);
  }

  if (preparationRef === "pi:" + PI_PROVIDER_KEY) {
    if (descriptor.origin !== "pi" || !/^pi-[0-9]+$/.test(id) ||
        descriptor.sourceRef !== "pi-auth:" + id) {
      throw "Pi account routing metadata changed.";
    }
    var authOnly = {
      origin: "pi", path: PI_AUTH_PATH, providerKey: PI_PROVIDER_KEY,
      type: "ready", persistFailed: false, readSource: "auth", persistSource: "pi"
    };
    var piCredential = withPiRouteLocks(ctx, authOnly, function () {
      return parseCredentialObject(readPiRouteBlock(ctx, authOnly).block, "pi");
    });
    if (piCredential.error) throw piCredential.error;
    var piSubject = piCredential.accountIdFromBlock;
    if (!validateRouteDescriptor(descriptor, id, "pi", piSubject, preparationRef)) {
      throw "Pi account identity changed.";
    }
    authOnly.accountId = piSubject;
    authOnly.credentialAccountId = piSubject;
    authOnly.credential = piCredential.credential;
    routes[id] = authOnly;
    return preparedRouteDescriptor(id, "Pi", piSubject, "pi", preparationRef, true);
  }

  if (descriptor.origin === "claustrum" && isNonEmptyString(preparationRef) &&
      id === "claustrum:" + preparationRef && descriptor.sourceRef === "claustrum-auth:" + id) {
    routes[id] = {
      origin: "claustrum", credentialId: preparationRef,
      accountId: descriptor.stableSubjectKey, type: "ready"
    };
    return preparedRouteDescriptor(id, descriptor.name, descriptor.stableSubjectKey, "claustrum", preparationRef, descriptor.isActive !== false);
  }

  throw "Account has no valid preparation selector.";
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
    return withPiRouteLocks(ctx, route, function () {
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
    return withPiRouteLocks(ctx, route, function () {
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
  if (route.origin === "pi") {
    var parsedPi = parseCredentialObject(readPiRouteBlock(ctx, route).block, "pi");
    if (parsedPi.error) throw parsedPi.error;
    if (parsedPi.accountIdFromBlock !== route.credentialAccountId) {
      throw "Pi Codex credential identity changed.";
    }
    return parsedPi.credential;
  }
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
    var selected = readPiRouteBlock(ctx, route);
    var block = selected.block;
    var parsed = parseCredentialObject(block, "pi");
    if (parsed.error || parsed.accountIdFromBlock !== route.credentialAccountId ||
        block.access.trim() !== route.selected.access || block.refresh.trim() !== route.selected.refresh || block.expires !== route.selected.expires) return false;
    if (typeof tokens.expiresAt !== "number" || !Number.isFinite(tokens.expiresAt) || tokens.expiresAt < 0) return false;
    block.access = tokens.access_token;
    if (isNonEmptyString(tokens.refresh_token)) block.refresh = tokens.refresh_token;
    block.expires = tokens.expiresAt;
    ctx.host.fs.writeText(route.path, JSON.stringify(selected.doc));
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
globalThis.__openusage_ctx.host.fs.subscribeFile(PI_ACCOUNTS_PATH);
globalThis.patchNeedsRefresh = patchNeedsRefresh;
globalThis.patchQueryTokenUsage = patchQueryTokenUsage;
globalThis.patchDiscoverAccounts = discoverAccounts;
globalThis.patchPrepareAccount = patchPrepareAccount;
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
var patchDiscoverAccounts = (globalThis.patchDiscoverAccounts);
var patchPrepareAccount = (globalThis.patchPrepareAccount);
