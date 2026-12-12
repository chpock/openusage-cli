// Keep the native local selection, without entering the cloud credential/consent path.
globalThis.__openusage_ast_patch = {
  expressions: [
    {
      target: "probe",
      match: "probeJunieCloudBalance(ctx, localFallbackBest)",
      with: "null",
      count: 1,
    },
    // CU-008: the SDK has no log.debug. Keep failed local sources nonfatal and
    // do not promote paths, request details or exception text to info level.
    {
      target: "probeLiveIdeRpc",
      match: 'ctx.host.log.debug("IDE RPC probe skipped for " + instancePath + ": " + String(e))',
      with: 'ctx.host.log.info("IDE quota RPC unavailable")',
      count: 1,
    },
    {
      target: "readJunieSessionIndexTimes",
      match: 'ctx.host.log.debug("failed reading junie session index: " + String(e))',
      with: 'ctx.host.log.info("Junie session index unavailable")',
      count: 1,
    },
    {
      target: "probeJunieSessions",
      match: 'ctx.host.log.debug("failed reading junie session " + eventsPath + ": " + String(e))',
      with: 'ctx.host.log.info("Junie session unavailable")',
      count: 1,
    },
    {
      target: "extractLastLogQuotaState",
      match: 'ctx.host.log.debug("failed reading idea.log " + logPath + ": " + String(e))',
      with: 'ctx.host.log.info("IDE log unavailable")',
      count: 1,
    },
  ],
};
