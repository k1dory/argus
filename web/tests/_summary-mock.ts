// Ответ запроса сводки паспорта (summaryAggregates) для моков ClickHouse:
// части — строками { k, … }, на выходе — одна строка с массивами кортежей.
type Part = { k: "class" | "node" | "ip" | "source"; source?: string; source_class?: string; node?: string; src_ip?: string; count: string | number; first_ts?: string; last_ts?: string };

export function summaryRows(parts: Part[]): Record<string, unknown>[] {
  const t = (r: Part) => [String(-Number(r.count)), r.source_class ?? "", r.node ?? "", r.src_ip ?? "", r.source ?? "", String(r.count), r.first_ts ?? "", r.last_ts ?? ""];
  const of = (k: Part["k"]) => parts.filter((p) => p.k === k).map(t);
  return [{ c: of("class"), n: of("node"), i: of("ip"), s: of("source") }];
}
