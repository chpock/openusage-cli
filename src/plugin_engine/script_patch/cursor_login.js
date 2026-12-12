// These callbacks are lexical arguments to the two shipped scripts only.
// The login is never part of the public export options or serialized state.
globalThis.__openusage_ast_patch = {
  expressions: [
    {
      target: "persistCursorBillingDaily",
      match: "ctx.host.cursorUsageExport.queryDaily({since: cursorSince31DaysAgo(), until: cursorUntilToday()})",
      with: "__cursorDaily(lastProbeAccessToken, cursorSince31DaysAgo(), cursorUntilToday())",
      count: 1,
    },
    {
      target: "attachCursorMtdUsage",
      match: "ctx.host.cursorUsageExport.queryMtd({})",
      with: "__cursorMtd(lastProbeAccessToken)",
      count: 1,
    },
  ],
};
