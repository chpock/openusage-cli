function patchCursorDailyCostLines(original, lines, ctx, daily, source) {
  if (!Array.isArray(daily)) return original(lines, ctx, daily, source);

  function dayKey(date) {
    function two(value) {
      return value < 10 ? "0" + value : String(value);
    }
    return String(date.getFullYear()) + two(date.getMonth() + 1) + two(date.getDate());
  }

  var endDate = new Date();
  endDate.setHours(0, 0, 0, 0);
  var endDay = dayKey(endDate);
  endDate.setDate(endDate.getDate() - 29);
  var startDay = dayKey(endDate);
  var bounded = daily.map(function (row) {
    if (!row) return row;
    var rowDay = String(row.date || "").replace(/[^0-9]/g, "").slice(0, 8);
    return rowDay.length === 8 && rowDay >= startDay && rowDay <= endDay ? row : null;
  });
  return original(lines, ctx, bounded, source);
}

globalThis.__openusage_ast_patch = {
  functions: [
    { target: "pushCursorDailyCostLines", with: "patchCursorDailyCostLines", mode: "wrap" },
  ],
};
