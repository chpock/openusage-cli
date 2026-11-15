globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadApiKey", with: "patchLoadApiKey", mode: "wrap" },
    { target: "requestJson", with: "patchRequestJson", mode: "wrap" },
    { target: "creditsLines", with: "patchCreditsLines", mode: "wrap" },
    { target: "appendSpend", with: "patchAppendSpend", mode: "wrap" },
  ],
};

var patchCreditsLines = (function () {
  function readNumber(value) {
    if (typeof value === "number") return Number.isFinite(value) ? value : null;
    if (typeof value !== "string" || !value.trim()) return null;
    var number = Number(value);
    return Number.isFinite(number) ? number : null;
  }

  function usdText(ctx, amount) {
    var cents = amount * 100;
    // Numbers this large cannot carry fractional-dollar precision.
    return "$" + String(Number.isFinite(cents) ? ctx.fmt.dollars(cents) : amount);
  }

  globalThis.patchAppendSpend = function (original, ctx, value, label, lines) {
    var before = lines.length;
    original(ctx, value, label, lines);
    if (lines.length > before) {
      lines[before].value = usdText(ctx, Math.max(0, readNumber(value)));
    }
  };

  return function (original, ctx, data) {
    var lines = original(ctx, data);
    for (var i = 0; i < lines.length; i += 1) {
      if (lines[i].type === "text" && lines[i].label === "Balance") {
        var used = Math.max(0, readNumber(data.total_usage));
        var credits = Math.max(0, readNumber(data.total_credits) || 0);
        lines[i].value = usdText(ctx, Math.max(0, credits - used));
      }
    }
    return lines;
  };
})();

var patchAppendSpend = (function () {
  return globalThis.patchAppendSpend;
})();


globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
    { target: "prepareAccount", with: "patchPrepareAccount", mode: "replace" },
  ],
};

var patchLoadApiKey = (function () {
  var sources = [
    { id: "opencode-0", origin: "opencode", name: "OpenCode", path: "~/.local/share/opencode/auth.json", preparationRef: "opencode:openrouter" },
    { id: "pi-0", origin: "pi", name: "Pi", path: "~/.pi/agent/auth.json", preparationRef: "pi:openrouter" },
  ];
  var routes = {};

  function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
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

  function readEntry(ctx, source) {
    var text;
    try {
      if (!ctx.host.fs.exists(source.path)) return undefined;
      text = source.origin === "pi" ? ctx.host.fs.withAuthFileLock(source.path, function () {
        return ctx.host.fs.readText(source.path);
      }) : ctx.host.fs.readText(source.path);
    } catch (_) {
      throw "Failed to read " + source.name + " auth.json.";
    }
    if (!text.trim()) return undefined;
    var doc;
    try {
      doc = JSON.parse(text);
    } catch (_) {
      throw "Invalid " + source.name + " auth.json.";
    }
    if (!isObject(doc)) throw "Invalid " + source.name + " auth.json.";
    return doc.openrouter;
  }

  function readKey(entry, source) {
    if (!isObject(entry)) throw "Invalid " + source.name + " openrouter API credentials.";
    var key;
    if (source.origin === "opencode" && entry.type === "api") key = entry.key;
    if (source.origin === "pi") {
      if (entry.type === "api_key") {
        key = entry.key;
        if (typeof key === "string" && (key.trim().charAt(0) === "!" || key.indexOf("$") !== -1)) {
          throw "Pi OpenRouter API-key expressions are not supported.";
        }
      } else if (entry.type === "oauth" && entry.refresh === "" &&
          typeof entry.expires === "number" && Number.isFinite(entry.expires) && entry.expires >= 0) {
        key = entry.access;
      }
    }
    if (typeof key !== "string" || !key.trim()) throw "Invalid " + source.name + " openrouter API credentials.";
    return key.trim();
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
      var route = {};
      try {
        var entry = readEntry(ctx, source);
        if (entry === undefined) continue;
        route.key = readKey(entry, source);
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
          routes[id] = { credentialId: entry.credentialId };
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
        throw "OpenRouter account routing metadata changed.";
      }
      var key;
      try {
        var entry = readEntry(ctx, source);
        if (entry === undefined) throw source.name + " OpenRouter credentials are no longer available.";
        key = readKey(entry, source);
      } catch (error) {
        routes[source.id] = { error: String(error) };
        return { id: source.id, origin: source.origin, name: source.name, preparationRef: source.preparationRef };
      }
      routes[source.id] = { key: key };
      return { id: source.id, origin: source.origin, name: source.name, preparationRef: source.preparationRef };
    }
    if (descriptor.origin === "claustrum" && typeof descriptor.preparationRef === "string" &&
        descriptor.preparationRef.length > 0 && descriptor.id === "claustrum:" + descriptor.preparationRef) {
      routes[descriptor.id] = { credentialId: descriptor.preparationRef };
      return Object.assign({}, descriptor);
    }
    throw "Account has no valid preparation selector.";
  };

  globalThis.patchLoadApiKey = function (original, ctx) {
    if (ctx.account.id === "default") return original(ctx);
    var route = routes[ctx.account.id];
    if (route.error) throw route.error;
    if (route.credentialId) {
      try {
        var credential = JSON.parse(ctx.host.claustrum.getCredential(route.credentialId));
        route.version = credential.recordVersion;
        return credential.accessToken;
      } catch (error) {
        throw String(error);
      }
    }
    return route.key;
  };

  globalThis.patchRequestJson = function (original, ctx, url, apiKey) {
    var response = original(ctx, url, apiKey);
    var route = routes[ctx.account.id];
    if (route && route.credentialId && response.status === 401) {
      try {
        ctx.host.claustrum.reportAuthFailure(route.credentialId, route.version, response.status);
      } catch (_) {
        ctx.host.log.warn("Failed to report provider authentication failure to Claustrum.");
      }
    }
    return response;
  };

  for (var i = 0; i < sources.length; i++) {
    globalThis.__openusage_ctx.host.fs.subscribeFile(sources[i].path);
  }
  return globalThis.patchLoadApiKey;
})();
var patchDiscoverAccounts = globalThis.patchDiscoverAccounts;
var patchPrepareAccount = globalThis.patchPrepareAccount;

var patchRequestJson = (function () { return globalThis.patchRequestJson; })();
