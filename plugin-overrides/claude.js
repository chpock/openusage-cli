globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadCredentials", with: "patchLoadCredentials", mode: "wrap" },
    { target: "saveCredentials", with: "patchSaveCredentials", mode: "wrap" },
    { target: "refreshToken", with: "patchRefreshToken", mode: "wrap" },
    { target: "needsRefresh", with: "patchNeedsRefresh", mode: "wrap" },
    { target: "fetchUsage", with: "patchFetchUsage", mode: "wrap" },
    { target: "queryTokenUsage", with: "patchQueryTokenUsage", mode: "wrap" },
    {
      target: "lookupLivePlan",
      mode: "inline",
      with: function (ctx, accessToken, oauth) {
        var binding = credentialLoginKey(ctx, oauth) + "\0" + String(accessToken);
        if (lookupLivePlan.retryBinding !== binding) {
          lookupLivePlan.retryBinding = binding;
          lookupLivePlan.retryUntilMs = 0;
        }
        if (cachedLivePlanTokenKey === accessToken) return cachedLivePlan;
        if (ctx.host.time.monotonicMs() < lookupLivePlan.retryUntilMs) return null;
        try {
          var response = fetchProfile(ctx, accessToken);
          if (!response || response.status < 200 || response.status >= 300) {
            if (response && response.status === 429) {
              var seconds = parseRetryAfterSeconds(response.headers);
              if (seconds !== null) {
                lookupLivePlan.retryUntilMs = ctx.host.time.monotonicMs() + seconds * 1000;
              }
            }
            ctx.host.log.warn("profile fetch failed: status=" + String(response && response.status));
            return null;
          }
          var profile = ctx.util.tryParseJson(response.bodyText);
          if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
            ctx.host.log.warn("profile fetch failed: invalid profile response");
            return null;
          }
          cachedLivePlan = formatLivePlan(ctx, profile, oauth);
          cachedLivePlanTokenKey = accessToken;
          lookupLivePlan.retryUntilMs = 0;
        } catch (error) {
          ctx.host.log.warn("profile fetch failed: " + String(error));
        }
        return cachedLivePlan;
      },
    },
  ],
  expressions: [
    { target: "probe", match: "Date.now()", with: "ctx.host.time.monotonicMs()", count: 1 },
    { target: "probe", match: "nowMs + backoffMs", with: "ctx.host.time.monotonicMs() + backoffMs", count: 1 },
  ],
};

globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
    { target: "prepareAccount", with: "patchPrepareAccount", mode: "replace" },
  ],
};

var patchLoadCredentials = (function () {
  var sources = [
    { id: "opencode-0", origin: "opencode", name: "OpenCode", path: "~/.local/share/opencode/auth.json", preparationRef: "opencode:anthropic" },
    { id: "pi-0", origin: "pi", name: "Pi", path: "~/.pi/agent/auth.json", preparationRef: "pi:anthropic" },
  ];
  var routes = {};

  function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function nonEmpty(value) {
    return typeof value === "string" && value.trim().length > 0;
  }

  function nativePreparationRef(id) {
    return "native:" + JSON.stringify(id);
  }

  function tagNativeDescriptor(descriptor) {
    if (!isObject(descriptor)) return descriptor;
    var tagged = Object.assign({}, descriptor);
    if (tagged.origin === undefined || tagged.origin === null) tagged.origin = "native";
    if (tagged.origin === "native") tagged.preparationRef = nativePreparationRef(tagged.id);
    return tagged;
  }

  function validate(entry, source) {
    if (!isObject(entry) || entry.type !== "oauth" ||
        !nonEmpty(entry.access) || !nonEmpty(entry.refresh) ||
        typeof entry.expires !== "number" || !Number.isFinite(entry.expires) || entry.expires < 0) {
      throw "Invalid " + source.name + " anthropic OAuth credentials.";
    }
    return entry;
  }

  function readDocument(ctx, source, locked) {
    var text;
    try {
      if (!ctx.host.fs.exists(source.path)) return null;
      text = source.origin === "pi" && !locked ? ctx.host.fs.withAuthFileLock(source.path, function () {
        return ctx.host.fs.readText(source.path);
      }) : ctx.host.fs.readText(source.path);
    } catch (_) {
      throw "Failed to read " + source.name + " auth.json.";
    }
    if (!text.trim()) return null;
    var doc;
    try {
      doc = JSON.parse(text);
    } catch (_) {
      throw "Invalid " + source.name + " auth.json.";
    }
    if (!isObject(doc)) throw "Invalid " + source.name + " auth.json.";
    return doc;
  }

  function selectEntry(route, entry) {
    route.selected = { access: entry.access, refresh: entry.refresh, expires: entry.expires };
    route.credentials = {
      oauth: { accessToken: entry.access.trim(), refreshToken: entry.refresh.trim(), expiresAt: entry.expires },
      source: route.source.origin,
      fullData: {},
    };
  }

  globalThis.patchDiscoverAccounts = function (ctx, original) {
    routes = {};
    var accounts = original ? original(ctx) : [
      { id: "default", origin: "native", preparationRef: nativePreparationRef("default"), errorPolicy: "hide-if-other-account" },
    ];
    if (original && Array.isArray(accounts)) {
      for (var nativeIndex = 0; nativeIndex < accounts.length; nativeIndex++) {
        accounts[nativeIndex] = tagNativeDescriptor(accounts[nativeIndex]);
      }
    }
    for (var i = 0; i < sources.length; i++) {
      var source = sources[i];
      var route = { source: source };
      try {
        var doc = readDocument(ctx, source);
        if (!doc || doc.anthropic === undefined) continue;
        selectEntry(route, validate(doc.anthropic, source));
      } catch (error) {
        route.error = error;
      }
      routes[source.id] = route;
      accounts.push({ id: source.id, origin: source.origin, name: source.name, preparationRef: source.preparationRef });
    }
    if (ctx.host.claustrum) {
      try {
        var entries = JSON.parse(ctx.host.claustrum.discoverAccounts());
        for (var j = 0; j < entries.length; j++) {
          var entry = entries[j];
          var id = "claustrum:" + entry.credentialId;
          routes[id] = { source: { origin: "claustrum" }, credentialId: entry.credentialId };
          accounts.push({ id: id, origin: "claustrum", name: entry.name, preparationRef: entry.credentialId });
        }
      } catch (error) {
        routes["claustrum-error"] = { error: String(error) };
        accounts.push({ id: "claustrum-error", origin: "claustrum", name: "Claustrum" });
      }
    }
    return accounts;
  };

  globalThis.patchPrepareAccount = function (ctx, descriptor) {
    if (!isObject(descriptor) || typeof descriptor.id !== "string" || !descriptor.id) {
      throw "Invalid account preparation descriptor.";
    }
    delete routes[descriptor.id];
    if (descriptor.origin === "claustrum" && descriptor.id === "claustrum-error" &&
        (descriptor.preparationRef === undefined || descriptor.preparationRef === null)) {
      routes[descriptor.id] = { error: "Claustrum is unavailable." };
      return Object.assign({}, descriptor);
    }
    if (descriptor.origin === "native" && descriptor.id === "default" &&
        descriptor.preparationRef === nativePreparationRef(descriptor.id)) {
      return Object.assign({}, descriptor);
    }
    for (var sourceIndex = 0; sourceIndex < sources.length; sourceIndex++) {
      var source = sources[sourceIndex];
      if (descriptor.preparationRef !== source.preparationRef) continue;
      if (descriptor.id !== source.id || descriptor.origin !== source.origin) {
        throw "Claude account routing metadata changed.";
      }
      var selected;
      try {
        var doc = readDocument(ctx, source);
        if (!doc || doc.anthropic === undefined) {
          throw source.name + " anthropic credentials are no longer available.";
        }
        selected = validate(doc.anthropic, source);
      } catch (error) {
        routes[source.id] = { source: source, error: String(error) };
        return {
          id: source.id,
          origin: source.origin,
          name: source.name,
          preparationRef: source.preparationRef
        };
      }
      routes[source.id] = { source: source };
      selectEntry(routes[source.id], selected);
      return {
        id: source.id,
        origin: source.origin,
        name: source.name,
        preparationRef: source.preparationRef
      };
    }
    if (descriptor.origin === "claustrum" && typeof descriptor.preparationRef === "string" &&
        descriptor.preparationRef.length > 0 && descriptor.id === "claustrum:" + descriptor.preparationRef) {
      routes[descriptor.id] = {
        source: { origin: "claustrum" },
        credentialId: descriptor.preparationRef
      };
      return Object.assign({}, descriptor);
    }
    throw "Account has no valid preparation selector.";
  };

  function readVaultCredential(ctx, route) {
    var credential;
    try {
      credential = JSON.parse(ctx.host.claustrum.getCredential(route.credentialId));
    } catch (error) {
      throw String(error);
    }
    route.version = credential.recordVersion;
    route.credentials = {
      oauth: { accessToken: credential.accessToken, refreshToken: "", expiresAt: credential.expiresAt, scopes: ["user:profile"] },
      source: "claustrum",
      fullData: {},
    };
    return route.credentials;
  }

  globalThis.patchLoadCredentials = function (original, ctx) {
    if (ctx.account.id === "default") return original(ctx);
    var route = routes[ctx.account.id];
    if (route.error) throw route.error;
    return route.source.origin === "claustrum" ? readVaultCredential(ctx, route) : route.credentials;
  };

  globalThis.patchSaveCredentials = function (original, ctx, source, serviceName, fullData) {
    if (source === "claustrum") throw "Claustrum owns credential persistence.";
    if (source !== "opencode" && source !== "pi") return original(ctx, source, serviceName, fullData);
    var route = routes[ctx.account.id];
    var selected = route.source;
    var doc = readDocument(ctx, selected, selected.origin === "pi");
    if (!doc || doc.anthropic === undefined) throw selected.name + " anthropic credentials disappeared during refresh.";
    validate(doc.anthropic, selected);
    if (doc.anthropic.access !== route.selected.access ||
        doc.anthropic.refresh !== route.selected.refresh || doc.anthropic.expires !== route.selected.expires) {
      throw selected.name + " anthropic credentials changed during refresh.";
    }
    var oauth = fullData.claudeAiOauth;
    doc.anthropic = validate(Object.assign({}, doc.anthropic, {
      access: oauth.accessToken,
      refresh: oauth.refreshToken,
      // Pi stores a renewal threshold five minutes before the token expires.
      expires: oauth.expiresAt - (selected.origin === "pi" ? 300000 : 0),
    }), selected);
    try {
      ctx.host.fs.writeText(selected.path, JSON.stringify(doc));
      route.selected = { access: doc.anthropic.access, refresh: doc.anthropic.refresh, expires: doc.anthropic.expires };
    } catch (_) {
      // Native refresh propagates string failures, but swallows Error objects.
      throw "Failed to save refreshed " + selected.name + " anthropic credentials.";
    }
  };

  globalThis.patchRefreshToken = function (original, ctx, credentials) {
    var route = routes[ctx.account.id];
    if (route && route.source && route.source.origin === "claustrum") {
      var previousVersion = route.version;
      var current = readVaultCredential(ctx, route);
      if (route.version <= previousVersion) {
        throw "Claustrum returned no newer credential after authentication failure; retry on the next refresh.";
      }
      Object.assign(credentials.oauth, current.oauth);
      route.credentials = credentials;
      return credentials.oauth.accessToken;
    }
    if (!route || route.source.origin !== "pi") return original(ctx, credentials);
    return ctx.host.fs.withAuthFileLock(route.source.path, function () {
      var doc = readDocument(ctx, route.source, true);
      if (!doc || doc.anthropic === undefined) throw "Pi anthropic credentials disappeared during refresh.";
      var entry = validate(doc.anthropic, route.source);
      var changed = entry.access !== route.selected.access || entry.refresh !== route.selected.refresh;
      selectEntry(route, entry);
      Object.assign(credentials.oauth, route.credentials.oauth);
      credentials.fullData = route.credentials.fullData;
      route.credentials = credentials;
      if (changed && entry.expires > Date.now()) return credentials.oauth.accessToken;
      var scoped = Object.create(ctx);
      var util = Object.create(ctx.util);
      util.request = function (request) {
        var response = ctx.util.request(request);
        if (response.status >= 200 && response.status < 300) {
          var body = ctx.util.tryParseJson(response.bodyText);
          if (!body || typeof body.expires_in !== "number" || !Number.isFinite(body.expires_in) || body.expires_in <= 0) {
            throw "Invalid Pi anthropic OAuth refresh expiry.";
          }
        }
        return response;
      };
      Object.defineProperty(scoped, "util", { value: util });
      return original(scoped, credentials);
    });
  };

  globalThis.patchNeedsRefresh = function (original, ctx, oauth, nowMs) {
    var route = routes[ctx.account.id];
    return route && route.source && route.source.origin === "claustrum" ? false : original(ctx, oauth, Date.now());
  };

  globalThis.patchFetchUsage = function (original, ctx, token) {
    var response = original(ctx, token);
    var route = routes[ctx.account.id];
    if (route && route.source && route.source.origin === "claustrum" &&
        response.status === 401) {
      try {
        ctx.host.claustrum.reportAuthFailure(route.credentialId, route.version, response.status);
      } catch (_) {
        ctx.host.log.warn("Failed to report provider authentication failure to Claustrum.");
      }
    }
    return response;
  };

  globalThis.patchQueryTokenUsage = function (original, ctx, homePath) {
    // Native Claude Code logs cannot be attributed to another credential source.
    if (ctx.account.id !== "default") return { status: "no_runner", data: null };
    return original(ctx, homePath);
  };

  for (var i = 0; i < sources.length; i++) {
    globalThis.__openusage_ctx.host.fs.subscribeFile(sources[i].path);
  }
  return globalThis.patchLoadCredentials;
})();
var patchDiscoverAccounts = globalThis.patchDiscoverAccounts;
var patchPrepareAccount = globalThis.patchPrepareAccount;

var patchSaveCredentials = (function () { return globalThis.patchSaveCredentials; })();
var patchRefreshToken = (function () { return globalThis.patchRefreshToken; })();
var patchNeedsRefresh = (function () { return globalThis.patchNeedsRefresh; })();
var patchFetchUsage = (function () { return globalThis.patchFetchUsage; })();
var patchQueryTokenUsage = (function () { return globalThis.patchQueryTokenUsage; })();
