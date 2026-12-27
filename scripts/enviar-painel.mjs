#!/usr/bin/env node
// Envia ao painel da B2SEC as issues que a pipeline mantém neste repositório. Só envia se o projeto
// tiver o secret PAINEL_B2SEC_CODIGO. Vai o que está escrito nas issues do robô (regra, arquivo, linha, biblioteca, versão e CVE);
// issue escrita por pessoa, código-fonte e valor de segredo não vão. O nome do repositório também não.
//
//   enviar-painel.mjs [--simular]     --simular mostra exatamente o que seria enviado, sem enviar
import { pathToFileURL } from "node:url";

import { buscarIssues } from "./issues-achados.mjs";

const PAINEL = "https://painel.b2sec.com.br/api/esteira";
const LIMITE = 500; // o mesmo do painel

/** Só os campos que o painel usa. As mais recentes primeiro, para o limite nunca deixar de fora um achado novo. */
export function montar(issues) {
  return {
    issues: issues
      .filter((i) => /<!-- achado:[a-z]+:\S+ -->/.test(i.body ?? ""))
      .sort((a, b) => (a.state === b.state ? b.number - a.number : a.state === "open" ? -1 : 1))
      .slice(0, LIMITE)
      .map((i) => ({
        number: i.number,
        title: i.title,
        body: i.body,
        state: i.state,
        state_reason: i.state_reason ?? null,
        created_at: i.created_at,
        closed_at: i.closed_at,
        labels: i.labels.map((l) => l.name).filter((n) => ["seguranca", "critica", "alta"].includes(n)),
      })),
  };
}

export async function enviar(dados, codigo, { url = PAINEL, esperar = 5000 } = {}) {
  for (let tentativa = 1; ; tentativa++) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${codigo}` },
      body: JSON.stringify(dados),
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    }).catch((e) => ({ ok: false, status: 0, json: async () => ({ erro: `o painel não respondeu (${e.message})` }) }));
    const corpo = await res.json().catch(() => ({}));
    if (res.ok) return corpo;
    // Fora do ar ou ocupado: tenta de novo. Código recusado ou dado inválido: repetir não resolve.
    if (tentativa < 3 && (res.status === 0 || res.status === 409 || res.status >= 500)) {
      await new Promise((r) => setTimeout(r, esperar * tentativa));
      continue;
    }
    throw new Error(corpo.erro ?? `o painel respondeu ${res.status}`);
  }
}

async function main() {
  const codigo = process.env.PAINEL_B2SEC_CODIGO?.trim();
  const simular = process.argv.includes("--simular");
  if (!codigo && !simular) return console.log("Sem o secret PAINEL_B2SEC_CODIGO: nada foi enviado.");
  const dados = montar(buscarIssues());
  if (simular) return console.log(JSON.stringify(dados, null, 2));
  try {
    const r = await enviar(dados, codigo);
    console.log(`Painel: ${dados.issues.length} achado(s) enviados, ${r.criados} novo(s), ${r.atualizados} atualizado(s).`);
  } catch (e) {
    console.log(`::warning::Os achados não chegaram ao painel da B2SEC: ${e.message}. As issues daqui não são afetadas.`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
