globalThis.__openusage_ast_patch = {
  functions: [
    { target: "loadAuthKey", with: "patchLoadAuthKey", mode: "wrap" },
  ],
};

globalThis.__openusage_function_overrides = {
  functions: [
    { target: "discoverAccounts", with: "patchDiscoverAccounts", mode: "replace" },
  ],
};

var patchLoadAuthKey = (function () {
  var AUTH_PATH = "~/.pi/agent/auth.json";
  var route;

  function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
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

  globalThis.patchDiscoverAccounts = function (ctx, original) {
    var accounts = original ? original(ctx) : [
      { id: "default", errorPolicy: "hide-if-other-account" },
    ];
    route = {};
    try {
      route.key = readKey(ctx);
    } catch (error) {
      route.error = String(error);
    }
    if (route.key !== undefined || route.error) {
      accounts.push({ id: "pi-0", origin: "pi", name: "Pi" });
    }
    return accounts;
  };

  globalThis.__openusage_ctx.host.fs.subscribeFile(AUTH_PATH);

  return function (original, ctx) {
    if (ctx.account.id === "default") return original(ctx);
    if (route.error) throw route.error;
    return route.key;
  };
})();
