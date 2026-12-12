// ── Copilot override: account discovery + source routing ──────────
// This override adds OpenCode and Pi accounts to the Copilot plugin.
// It routes only native accounts through native token discovery and keeps
// each additional account bound to its prepared credential source.

globalThis.__openusage_ast_patch = {
  functions: [
    { target: "buildTokenLoaders", with: "patchBuildTokenLoaders", mode: "wrap" }
  ],
  expressions: [
    {
      target: "resolveConfiguredHost",
      match: 'ctx.host && ctx.host.env && typeof ctx.host.env.get === "function" ? ctx.host.env.get("GH_HOST") : null',
      with: 'ctx.account && ctx.account.id !== "default" ? null : (ctx.host && ctx.host.env && typeof ctx.host.env.get === "function" ? ctx.host.env.get("GH_HOST") : null)',
      count: 1
    }
  ]
};

globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
    { target: "prepareAccount", with: "patchPrepareAccount", mode: "replace" }
  ]
};

// The AST transformer requires a top-level callback binding. Credential
// routes and their helpers remain private to this closure.
var patchBuildTokenLoaders = (function () {

// ── Helpers ───────────────────────────────────────────────────────

function isNonEmptyString(v) {
  return typeof v === "string" && v.length > 0;
}

function isPlainObject(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function logWarn(ctx, msg) {
  try {
    if (ctx && ctx.host && ctx.host.log && typeof ctx.host.log.warn === "function") {
      ctx.host.log.warn(msg);
    }
  } catch (_) {}
}

function parseJsonLoose(text) {
  if (!isNonEmptyString(text)) return null;
  try {
    return JSON.parse(text);
  } catch (_) {
    return null;
  }
}

function parseCopilotCredential(block) {
  if (!isPlainObject(block)) {
    return { error: "Invalid github-copilot credentials" };
  }
  var token = isNonEmptyString(block.access) ? block.access.trim() : "";
  if (!token) {
    return { error: "Invalid github-copilot credentials" };
  }
  return { token: token };
}

// ── Route registry ────────────────────────────────────────────────
// Populated by discoverAccounts. Each entry maps accountId -> route.

var ROUTE_REGISTRY = {};

var COPILOT_PROVIDER_KEY = "github-copilot";
var PI_AUTH_PATH = "~/.pi/agent/auth.json";
var PI_ACCOUNTS_PATH = "~/.pi/agent/accounts.json";
var PI_ACCOUNTS_ERROR_REF = "pi:accounts-error";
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

function piAccountPreparationRef(accountId) {
  return "pi:account:" + JSON.stringify(accountId);
}

function readPiAccountEntries(ctx) {
  var file = selectedReadJsonFile(ctx, PI_ACCOUNTS_PATH, "missing", "Pi accounts", true);
  if (file.kind === "error") throw "Failed to read or parse Pi accounts.json.";
  var entries = file.kind === "value" ? file.doc[COPILOT_PROVIDER_KEY] : undefined;
  if (entries === undefined) return null;
  if (!Array.isArray(entries)) throw "Pi accounts.json: '" + COPILOT_PROVIDER_KEY + "' must be a list of account entries.";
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

function parsePiToken(entry) {
  if (!isPlainObject(entry) || entry.type !== "oauth" || typeof entry.access !== "string" ||
      !isNonEmptyString(entry.refresh) || !entry.refresh.trim() ||
      typeof entry.expires !== "number" || !Number.isFinite(entry.expires) || entry.expires < 0) {
    return { error: "Invalid Pi github-copilot OAuth credentials." };
  }
  if (entry.enterpriseUrl !== undefined && entry.enterpriseUrl !== "" && entry.enterpriseUrl !== "github.com") {
    return { error: "Pi Copilot Enterprise credentials are not supported." };
  }
  // Pi stores the GitHub token in refresh; access is an inference-only token.
  return { token: entry.refresh.trim() };
}

function readPiAuthToken(ctx) {
  return ctx.host.fs.withAuthFileLock(PI_AUTH_PATH, function () {
    var file = selectedReadJsonFile(ctx, PI_AUTH_PATH, "missing", "Pi auth", true);
    if (file.kind !== "value" || file.doc[COPILOT_PROVIDER_KEY] === undefined) {
      throw file.error || "Pi Copilot credentials are no longer available.";
    }
    return parsePiToken(file.doc[COPILOT_PROVIDER_KEY]);
  });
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
  var doc = parseJsonLoose(text);
  if (!isPlainObject(doc)) return { kind: "error", error: "Invalid " + kindLabel + " file" };
  return { kind: "value", doc: doc };
}

function selectedReadAuthToken(ctx, authPath) {
  var authResult = selectedReadJsonFile(ctx, authPath, "missing", "auth");
  if (authResult.kind !== "value") {
    if (authResult.kind === "missing" || authResult.kind === "empty") return { error: "Invalid github-copilot credentials" };
    return { error: authResult.error };
  }
  var copilot = authResult.doc[COPILOT_PROVIDER_KEY];
  if (copilot === undefined) return { error: "Invalid github-copilot credentials" };
  return parseCopilotCredential(copilot);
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

function readSelectedAccountsEntry(ctx, path, accountId) {
  var result = selectedReadJsonFile(ctx, path, "missing", "accounts");
  if (result.kind !== "value") return null;
  var entries = result.doc[COPILOT_PROVIDER_KEY];
  if (!Array.isArray(entries) || validateSelectedAccountsEntries(entries)) return null;
  var selected = null;
  for (var index = 0; index < entries.length; index++) {
    var entry = entries[index];
    if (isPlainObject(entry) && isNonEmptyString(entry.accountId) && entry.accountId.trim() === accountId) {
      if (selected !== null) return null;
      selected = entry;
    }
  }
  return selected;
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
  var keys = Object.keys(ROUTE_REGISTRY);
  for (var i = 0; i < keys.length; i++) {
    delete ROUTE_REGISTRY[keys[i]];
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

  function pushErrorRoute(routeId, path, message, label, preparationRef) {
    ROUTE_REGISTRY[routeId] = {
      path: path,
      token: null,
      error: message
    };
    accounts.push(buildAccountDescriptor(routeId, label || routeId, undefined, "opencode", preparationRef));
    logWarn(ctx, "copilot override: " + message + " (path: " + path + ", account: " + routeId + ")");
  }


  function discoverLegacyAuthRoute(source, sourceIndex) {
    var authPath = source.authPath;
    var authResult = selectedReadJsonFile(ctx, authPath, "missing", "auth");
    if (authResult.kind === "missing" || authResult.kind === "empty") {
      return;
    }
    if (authResult.kind === "error") {
      var readErrorId = reserveRouteId("opencode-" + sourceIndex);
      pushErrorRoute(readErrorId, authPath, authResult.error, readErrorId, opencodeLegacyPreparationRef(sourceIndex));
      return;
    }

    var copilot = authResult.doc[COPILOT_PROVIDER_KEY];
    if (copilot === undefined) {
      return;
    }

    var parsed = parseCopilotCredential(copilot);
    var routeId = reserveRouteId("opencode-" + sourceIndex);
    if (parsed.error) {
      pushErrorRoute(routeId, authPath, parsed.error, routeId, opencodeLegacyPreparationRef(sourceIndex));
      return;
    }

    ROUTE_REGISTRY[routeId] = {
      path: authPath,
      token: parsed.token,
      error: null,
      readSource: "auth"
    };

    accounts.push(buildAccountDescriptor(routeId, "OpenCode " + (accounts.length + 1), routeId, "opencode", opencodeLegacyPreparationRef(sourceIndex)));
  }

  function readAccountsEntryData(path, providerKey, index) {
    var docResult = selectedReadJsonFile(ctx, path, "missing", "accounts");
    if (docResult.kind !== "value") return null;
    var providerEntries = docResult.doc[providerKey];
    if (!Array.isArray(providerEntries)) return null;
    if (index < 0 || index >= providerEntries.length) return null;
    var entry = providerEntries[index];
    if (!isPlainObject(entry)) return null;
    return entry.data;
  }

  for (var si = 0; si < OPENCODE_SOURCES.length; si++) {
    var source = OPENCODE_SOURCES[si];
    var authPath = source.authPath;
    var accountsPath = source.accountsPath;

    var accountsResult = selectedReadJsonFile(ctx, accountsPath, "missing", "accounts");

    if (accountsResult.kind === "missing" || accountsResult.kind === "empty") {
      discoverLegacyAuthRoute(source, si);
      continue;
    }

    if (accountsResult.kind === "error") {
      var parseErrorId = nextRouteId();
      pushErrorRoute(parseErrorId, accountsPath, accountsResult.error, parseErrorId, opencodeSourceErrorPreparationRef(si));
      continue;
    }

    var providerEntries = accountsResult.doc[COPILOT_PROVIDER_KEY];
    if (providerEntries === undefined) {
      discoverLegacyAuthRoute(source, si);
      continue;
    }

    if (!Array.isArray(providerEntries)) {
      var badProviderId = nextRouteId();
      pushErrorRoute(
        badProviderId,
        accountsPath,
        "Accounts configuration error: '" + COPILOT_PROVIDER_KEY + "' must be a list of account entries.",
        badProviderId,
        opencodeSourceErrorPreparationRef(si)
      );
      continue;
    }

    var accountsValidationError = validateSelectedAccountsEntries(providerEntries);
    if (accountsValidationError) {
      var validationErrorId = reserveRouteId("opencode-" + si);
      pushErrorRoute(validationErrorId, accountsPath, accountsValidationError, validationErrorId, opencodeSourceErrorPreparationRef(si));
      continue;
    }

    for (var ai = 0; ai < providerEntries.length; ai++) {
      var entry = providerEntries[ai];

      if (!isPlainObject(entry)) {
        var invalidEntryId = nextRouteId();
        pushErrorRoute(invalidEntryId, accountsPath, "Invalid account entry at index " + ai, invalidEntryId);
        continue;
      }

      var declaredAccountId = isNonEmptyString(entry.accountId) ? entry.accountId.trim() : "";
      if (!declaredAccountId) {
        var missingAccountId = nextRouteId();
        pushErrorRoute(missingAccountId, accountsPath, "Invalid account entry at index " + ai + ": accountId is required", missingAccountId);
        continue;
      }

      var routeId = reserveRouteId(declaredAccountId);

      var isActive = entry.isActive === true;
      var parsed;
      if (isActive) {
        parsed = selectedReadAuthToken(ctx, authPath);
      } else {
        parsed = parseCopilotCredential(entry.data);
      }

      if (!parsed || parsed.error) {
        pushErrorRoute(routeId, isActive ? authPath : accountsPath, (parsed && parsed.error) || "Invalid github-copilot credentials", declaredAccountId, opencodeAccountPreparationRef(si, declaredAccountId));
        continue;
      }

      ROUTE_REGISTRY[routeId] = {
        path: authPath,
        authPath: authPath,
        accountsPath: accountsPath,
        accountId: declaredAccountId,
        token: parsed.token,
        error: null,
        readSource: isActive ? "auth" : "accounts",
        accountsIndex: ai
      };

      accounts.push(buildAccountDescriptor(routeId, declaredAccountId, declaredAccountId, "opencode", opencodeAccountPreparationRef(si, declaredAccountId)));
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
      return readPiAccountEntries(ctx);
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
      if (piResult.kind === "error" || (piResult.kind === "value" && piResult.doc[COPILOT_PROVIDER_KEY] !== undefined)) {
        var piId = reservePiId();
        var parsed = piResult.kind === "value" ? parsePiToken(piResult.doc[COPILOT_PROVIDER_KEY]) : { error: "Failed to read or parse Pi auth.json." };
        ROUTE_REGISTRY[piId] = { path: PI_AUTH_PATH, origin: "pi", error: parsed.error, token: parsed.token };
        accounts.push(buildAccountDescriptor(piId, "Pi", piId, "pi", "pi:" + COPILOT_PROVIDER_KEY));
      }
    }
  } catch (error) {
    var piErrorId = reservePiId();
    ROUTE_REGISTRY[piErrorId] = { error: String(error) };
    accounts.push(buildAccountDescriptor(piErrorId, "Pi", undefined, "pi", PI_ACCOUNTS_ERROR_REF));
  }
  return accounts;
}

function patchPrepareAccount(ctx, descriptor) {
  if (!isPlainObject(descriptor) || !isNonEmptyString(descriptor.id)) {
    throw "Invalid account preparation descriptor.";
  }
  var id = descriptor.id;
  delete ROUTE_REGISTRY[id];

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
      var sourceErrorEntries = sourceErrorResult.doc[COPILOT_PROVIDER_KEY];
      if (sourceErrorEntries !== undefined) {
        if (!Array.isArray(sourceErrorEntries)) {
          throw "Accounts configuration error: '" + COPILOT_PROVIDER_KEY + "' must be a list of account entries.";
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
      if (accountsResult.kind === "value" && accountsResult.doc[COPILOT_PROVIDER_KEY] !== undefined) {
        throw "OpenCode legacy account source changed.";
      }
      var legacy = selectedReadAuthToken(ctx, source.authPath);
      if (legacy.error) throw legacy.error;
      if (!validateRouteDescriptor(descriptor, id, "opencode", id, preparationRef)) {
        throw "OpenCode account identity changed.";
      }
      ROUTE_REGISTRY[id] = {
        path: source.authPath,
        token: legacy.token,
        error: null,
        readSource: "auth"
      };
      return preparedRouteDescriptor(id, descriptor.name, id, "opencode", preparationRef, true);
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
    var accounts = selectedReadJsonFile(ctx, source.accountsPath, "missing", "accounts");
    if (accounts.kind !== "value") throw accounts.error || "OpenCode accounts file is missing or empty.";
    var entries = accounts.doc[COPILOT_PROVIDER_KEY];
    if (!Array.isArray(entries)) throw "OpenCode accounts configuration is no longer valid.";
    var validationError = validateSelectedAccountsEntries(entries);
    if (validationError) throw validationError;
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
    var credential = isActive
      ? selectedReadAuthToken(ctx, source.authPath)
      : parseCopilotCredential(selectedEntry.data);
    if (credential.error) throw credential.error;
    if (descriptor.stableSubjectKey !== declaredAccountId) throw "OpenCode account identity changed.";
    ROUTE_REGISTRY[id] = {
      path: source.authPath,
      authPath: source.authPath,
      accountsPath: source.accountsPath,
      accountId: declaredAccountId,
      token: credential.token,
      error: null,
      readSource: isActive ? "auth" : "accounts",
      accountsIndex: selectedIndex
    };
    return preparedRouteDescriptor(id, declaredAccountId, declaredAccountId, "opencode", preparationRef, isActive);
  }

  if (descriptor.origin === "pi" && preparationRef === PI_ACCOUNTS_ERROR_REF) {
    ctx.host.fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      readPiAccountEntries(ctx);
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
    var parsed = ctx.host.fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      var entries = readPiAccountEntries(ctx);
      var entry = entries && entries.find(function (candidate) {
        return candidate.accountId.trim() === piListId;
      });
      if (!entry || (entry.isActive === true) !== active) {
        throw "Selected Pi Copilot account is no longer available in the same file.";
      }
      return active ? readPiAuthToken(ctx) : parsePiToken(entry.data);
    });
    if (parsed.error) throw parsed.error;
    ROUTE_REGISTRY[id] = { path: active ? PI_AUTH_PATH : PI_ACCOUNTS_PATH, origin: "pi", token: parsed.token };
    return preparedRouteDescriptor(id, piListId, piListId, "pi", preparationRef, active);
  }

  if (preparationRef === "pi:" + COPILOT_PROVIDER_KEY) {
    if (descriptor.origin !== "pi" || !/^pi-[0-9]+$/.test(id) ||
        descriptor.sourceRef !== "pi-auth:" + id) {
      throw "Pi account routing metadata changed.";
    }
    var piCredential = ctx.host.fs.withAuthFileLock(PI_ACCOUNTS_PATH, function () {
      if (readPiAccountEntries(ctx) !== null) throw "Pi Copilot account list appeared after discovery.";
      return readPiAuthToken(ctx);
    });
    if (piCredential.error) throw piCredential.error;
    if (!validateRouteDescriptor(descriptor, id, "pi", id, preparationRef)) {
      throw "Pi account identity changed.";
    }
    ROUTE_REGISTRY[id] = {
      path: PI_AUTH_PATH,
      origin: "pi",
      token: piCredential.token,
      error: null,
      readSource: "auth"
    };
    return preparedRouteDescriptor(id, "Pi", id, "pi", preparationRef, true);
  }

  throw "Account has no valid preparation selector.";
}

// ── AST patch implementations ─────────────────────────────────────

function patchBuildTokenLoaders(originalBuildTokenLoaders, ctx, host) {
  if (!ctx.account || ctx.account.id === "default") {
    return originalBuildTokenLoaders(ctx, host);
  }

  var accountId = ctx.account && ctx.account.id;
  var route = ROUTE_REGISTRY[accountId];
  if (!route) {
    logWarn(ctx, "copilot override: unknown account route for " + String(accountId));
    throw "Unknown account: " + accountId;
  }
  if (route.error) {
    logWarn(ctx, "copilot override: route error for " + String(accountId) + ": " + route.error);
    throw route.error;
  }

  if (route.readSource === "accounts") {
    var latestEntry = readSelectedAccountsEntry(ctx, route.accountsPath, route.accountId);
    if (!latestEntry || latestEntry.isActive === true) {
      throw "Selected OpenCode Copilot account is no longer available.";
    }
    var latestCredential = parseCopilotCredential(latestEntry.data);
    if (latestCredential.error) throw latestCredential.error;
    route.token = latestCredential.token;
  }

  var credential = {
    token: route.token,
    domain: null,
    source: route.origin || "opencode"
  };
  return [function () { return credential; }];
}

// Subscribe to candidate paths so the monitor knows about them.
for (var sj = 0; sj < OPENCODE_SOURCES.length; sj++) {
  globalThis.__openusage_ctx.host.fs.subscribeFile(OPENCODE_SOURCES[sj].authPath);
  globalThis.__openusage_ctx.host.fs.subscribeFile(OPENCODE_SOURCES[sj].accountsPath);
}

globalThis.__openusage_ctx.host.fs.subscribeFile(PI_AUTH_PATH);
globalThis.__openusage_ctx.host.fs.subscribeFile(PI_ACCOUNTS_PATH);
globalThis.patchDiscoverAccounts = discoverAccounts;
globalThis.patchPrepareAccount = patchPrepareAccount;
return patchBuildTokenLoaders;
})();
