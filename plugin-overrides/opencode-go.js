globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadAuthCredential", with: "patchLoadAuthCredential", mode: "wrap" },
  ],
};

globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
    { target: "prepareAccount", with: "patchPrepareAccount", mode: "replace" },
  ],
};

var patchLoadAuthCredential = (function () {
  var AUTH_PATH = "~/.pi/agent/auth.json";
  var route;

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

  function readKey(ctx) {
    var text;
    try {
      if (!ctx.host.fs.exists(AUTH_PATH)) return undefined;
      text = ctx.host.fs.withAuthFileLock(AUTH_PATH, function () {
        return ctx.host.fs.readText(AUTH_PATH);
      });
    } catch (_) {
      throw "Failed to read Pi auth.json.";
    }
    if (!text.trim()) return undefined;
    var doc;
    try {
      doc = JSON.parse(text);
    } catch (_) {
      throw "Invalid Pi auth.json.";
    }
    if (!isObject(doc)) throw "Invalid Pi auth.json.";
    var entry = doc["opencode-go"];
    if (entry === undefined) return undefined;
    if (!isObject(entry) || entry.type !== "api_key" ||
        typeof entry.key !== "string" || !entry.key.trim()) {
      throw "Invalid Pi opencode-go API credentials.";
    }
    var key = entry.key.trim();
    if (key.charAt(0) === "!" || key.indexOf("$") !== -1) {
      throw "Pi OpenCode Go API-key expressions are not supported.";
    }
    return key;
  }

  function patchDiscoverAccounts(ctx, original) {
    var accounts = original ? original(ctx) : [
      {
        id: "default",
        origin: "native",
        preparationRef: nativePreparationRef("default"),
        errorPolicy: "hide-if-other-account",
      },
    ];
    if (original && Array.isArray(accounts)) {
      for (var nativeIndex = 0; nativeIndex < accounts.length; nativeIndex++) {
        accounts[nativeIndex] = tagNativeDescriptor(accounts[nativeIndex]);
      }
    }
    route = {};
    try {
      route.key = readKey(ctx);
    } catch (error) {
      route.error = String(error);
    }
    if (route.key !== undefined || route.error) {
      accounts.push({ id: "pi-0", origin: "pi", name: "Pi", preparationRef: "pi:opencode-go" });
    }
    return accounts;
  }

  function patchPrepareAccount(ctx, descriptor) {
    if (!isObject(descriptor) || typeof descriptor.id !== "string" || !descriptor.id) {
      throw "Invalid account preparation descriptor.";
    }
    route = {};
    if (descriptor.origin === "native" && descriptor.id === "default" &&
        descriptor.preparationRef === nativePreparationRef(descriptor.id)) {
      return Object.assign({}, descriptor);
    }
    if (descriptor.id !== "pi-0" || descriptor.origin !== "pi" ||
        descriptor.preparationRef !== "pi:opencode-go") {
      throw "Account has no valid preparation selector.";
    }
    var key = readKey(ctx);
    if (key === undefined) throw "Pi OpenCode Go credentials are no longer available.";
    route.key = key;
    return Object.assign({}, descriptor);
  }

  function patchLoadAuthCredential(original, ctx) {
    var account = ctx && ctx.account;
    if (account && account.id === "default") {
      return original(ctx);
    }
    if (!account || account.id !== "pi-0") {
      throw "Account has no valid OpenCode Go credential route.";
    }
    if (route && route.error) throw route.error;
    if (!route || typeof route.key !== "string" || !route.key) {
      throw "Pi OpenCode Go credentials are no longer available.";
    }
    return { token: route.key, kind: "apiKey", orgId: null };
  }

  globalThis.__openusage_ctx.host.fs.subscribeFile(AUTH_PATH);
  globalThis.patchDiscoverAccounts = patchDiscoverAccounts;
  globalThis.patchPrepareAccount = patchPrepareAccount;
  return patchLoadAuthCredential;
})();
