#!/usr/bin/env node
// O Semgrep completa a mensagem com o trecho do código que casou com a regra. Aqui ela volta ao texto original da
// regra (que vem no SARIF) e sobram só regra, arquivo, linha e severidade: nem o código nem um segredo escrito
// nele chegam às issues ou ao painel.
//
//   sem-trechos.mjs <semgrep.json> <semgrep.sarif> <saida.json>
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function semTrechos(json, sarif) {
  const textos = new Map(sarif.runs.flatMap((r) => r.tool.driver.rules ?? []).map((r) => [r.id, r.fullDescription?.text]));
  return {
    results: json.results.map((r) => ({
      check_id: r.check_id,
      path: r.path,
      start: { line: r.start.line },
      extra: {
        severity: r.extra.severity,
        message: textos.get(r.check_id) || `Veja a regra ${r.check_id}.`,
        metadata: { impact: r.extra.metadata?.impact, confidence: r.extra.metadata?.confidence },
      },
    })),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [json, sarif, saida] = process.argv.slice(2);
  const ler = (f) => JSON.parse(readFileSync(f, "utf8"));
  writeFileSync(saida, JSON.stringify(semTrechos(ler(json), ler(sarif)), null, 2));
}
