#!/usr/bin/env node
// Transforma os achados dos scanners em issues do GitHub, uma por ação de correção (ex.: "atualizar mysql2"
// reúne todos os CVEs do mysql2). Cria, atualiza, reabre e fecha sozinho. Só roda na `main`.
//
//   issues-achados.mjs <origem> <arquivo.json> [mais.json] [--simular]
//
// Cada execução só mexe nas issues da própria origem. Fechar uma issue como "not planned" é aceitar o risco:
// ela não reabre. Fechada como concluída com o problema ainda presente, reabre.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const LABEL = "seguranca";
const NIVEIS = { CRITICAL: "crítica", HIGH: "alta" };

/** Texto vindo de scanner ou base de CVE: sem quebrar tabela, sem HTML e sem notificar ninguém com @. */
export function limpar(texto, max = 200) {
  const s = String(texto ?? "")
    .replace(/[\r\n|`<>]+/g, " ")
    .replace(/@/g, "@\u200b")
    .trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

const pior = (lista) => (lista.includes("CRITICAL") ? "CRITICAL" : "HIGH");

function juntar(itens) {
  const grupos = new Map();
  for (const it of itens) grupos.set(it.chave, [...(grupos.get(it.chave) ?? []), it]);
  return [...grupos.entries()].sort(([a], [b]) => (a < b ? -1 : 1));
}

const tabelaCves = (vs) => {
  const unicas = [...new Map(vs.map((v) => [`${v.VulnerabilityID} ${v.PkgName} ${v.InstalledVersion}`, v])).values()];
  unicas.sort((a, b) => `${a.Severity}${a.PkgName}${a.VulnerabilityID}`.localeCompare(`${b.Severity}${b.PkgName}${b.VulnerabilityID}`));
  const linhas = unicas.slice(0, 60).map(
    (v) =>
      `| ${NIVEIS[v.Severity]} | ${limpar(v.PkgName)} ${limpar(v.InstalledVersion)} | ${limpar(v.VulnerabilityID)} | ${limpar(v.FixedVersion)} | ${limpar(v.Title, 120)} |`,
  );
  if (unicas.length > 60) linhas.push(`\nE mais ${unicas.length - 60}.`);
  return ["| Severidade | Pacote | Vulnerabilidade | Corrigido em | Resumo |", "| --- | --- | --- | --- | --- |", ...linhas].join("\n");
};

/** Vulnerabilidades altas e críticas com correção disponível. */
function vulnerabilidades(json) {
  return (json.Results ?? []).flatMap((r) =>
    (r.Vulnerabilities ?? [])
      .filter((v) => NIVEIS[v.Severity] && v.FixedVersion)
      .map((v) => ({ ...v, alvo: r.Target, classe: r.Class, tipo: r.Type })),
  );
}

export const ORIGENS = {
  // Severidade ERROR com confiança média ou alta. "Crítica" segue a regra que reprova (avaliar-semgrep.sh).
  codigo(jsons) {
    const itens = jsons
      .flatMap((j) => j.results)
      .filter((r) => r.extra.severity === "ERROR" && ["MEDIUM", "HIGH"].includes(r.extra.metadata?.confidence))
      .map((r) => ({
        chave: `${r.check_id.split(".").pop()}:${r.path}`,
        regra: r.check_id.split(".").pop(),
        arquivo: r.path,
        linha: r.start.line,
        mensagem: r.extra.message,
        nivel: r.extra.metadata.impact === "HIGH" ? "CRITICAL" : "HIGH",
      }));
    return juntar(itens).map(([chave, g]) => ({
      chave,
      nivel: pior(g.map((i) => i.nivel)),
      titulo: `Código: ${g[0].regra} em ${g[0].arquivo}`,
      corpo: `${limpar(g[0].mensagem, 1000)}\n\nOnde:\n${g.map((i) => `- \`${limpar(i.arquivo)}:${i.linha}\``).join("\n")}`,
    }));
  },

  bibliotecas(jsons) {
    const vulns = jsons.flatMap(vulnerabilidades).map((v) => ({ ...v, chave: v.PkgName }));
    const misconfig = jsons
      .flatMap((j) => j.Results ?? [])
      .flatMap((r) => (r.Misconfigurations ?? []).map((m) => ({ ...m, alvo: r.Target, chave: `${r.Target}:${m.ID}` })))
      .filter((m) => NIVEIS[m.Severity]);
    return [
      ...juntar(vulns).map(([chave, g]) => ({
        chave,
        nivel: pior(g.map((v) => v.Severity)),
        titulo: `Biblioteca: atualizar ${chave}`,
        corpo: tabelaCves(g),
      })),
      ...juntar(misconfig).map(([chave, g]) => ({
        chave,
        nivel: pior(g.map((m) => m.Severity)),
        titulo: `Configuração: ${limpar(g[0].ID)} em ${limpar(g[0].alvo)}`,
        corpo: `${limpar(g[0].Title)}\n\n${limpar(g[0].Resolution, 500)}`,
      })),
    ];
  },

  // Um item por binário ou por conjunto de pacotes do sistema: é assim que se corrige.
  imagem(jsons) {
    const itens = jsons
      .flatMap(vulnerabilidades)
      // As bibliotecas do próprio projeto (em /app) já viram issue pela origem "bibliotecas".
      .filter((v) => !(v.PkgPath ?? "").startsWith("app/"))
      .map((v) => {
        if (v.classe === "os-pkgs") return { ...v, chave: "sistema", nome: "pacotes do Debian" };
        if (v.tipo === "gobinary") return { ...v, chave: v.alvo, nome: v.alvo.split("/").pop() };
        return { ...v, chave: `pacote:${v.PkgName}`, nome: v.PkgName };
      });
    return juntar(itens).map(([chave, g]) => ({
      chave,
      nivel: pior(g.map((v) => v.Severity)),
      titulo: `Imagem Docker: atualizar ${g[0].nome}`,
      corpo: tabelaCves(g),
    }));
  },

  // Imagens prontas de outros fornecedores: só crítica, porque a correção não depende de nós.
  terceiros(jsons) {
    const itens = jsons.flatMap((j) =>
      vulnerabilidades(j)
        .filter((v) => v.Severity === "CRITICAL")
        .map((v) => ({ ...v, chave: j.ArtifactName })),
    );
    return juntar(itens).map(([chave, g]) => ({
      chave,
      nivel: "CRITICAL",
      titulo: `Imagem de terceiros: ${chave} tem vulnerabilidade crítica`,
      corpo: `A correção depende de o fornecedor publicar uma imagem nova.\n\n${tabelaCves(g)}`,
    }));
  },

  // Nunca usa Secret, Match, Line nem Message: só tipo, arquivo, linha e commit.
  segredos(jsons) {
    const itens = jsons.flat().map((s) => ({ chave: `${s.RuleID}:${s.File}`, regra: s.RuleID, arquivo: s.File, linha: s.StartLine, commit: s.Commit }));
    return juntar(itens).map(([chave, g]) => ({
      chave,
      nivel: "CRITICAL",
      titulo: `Segredo: ${limpar(g[0].regra)} em ${limpar(g[0].arquivo)}`,
      corpo: [
        "Troque a credencial primeiro: apagar do código não basta, porque ela continua no histórico. Depois registre a impressão digital em `.gitleaksignore`, com o motivo.",
        "",
        ...g.map((i) => `- \`${limpar(i.arquivo)}:${Number(i.linha)}\` no commit ${limpar(i.commit).slice(0, 7)}`),
      ].join("\n"),
    }));
  },
};

const marca = (origem, chave) => `<!-- achado:${origem}:${encodeURIComponent(chave)} -->`;

/** Compara achados com as issues existentes e devolve o que fazer. Função pura, coberta por teste. */
export function planejar(origem, achados, issues) {
  const daOrigem = issues.filter((i) => (i.body ?? "").includes(`<!-- achado:${origem}:`));
  const acoes = [];
  const vistas = new Set();
  for (const a of achados) {
    const m = marca(origem, a.chave);
    const title = limpar(a.titulo, 200);
    const body = `**Severidade:** ${NIVEIS[a.nivel]}\n\n${a.corpo}\n\n---\nIssue mantida pela pipeline de segurança: fecha sozinha quando o achado some. Para aceitar o risco, feche como "not planned".\n${m}`;
    const labels = [LABEL, a.nivel === "CRITICAL" ? "critica" : "alta"];
    const mesmas = daOrigem.filter((i) => i.body.includes(m));
    const atual = mesmas.find((i) => i.state === "open") ?? mesmas[0];
    if (!atual) {
      acoes.push({ tipo: "criar", title, body, labels });
      continue;
    }
    vistas.add(atual.number);
    if (atual.state === "closed" && atual.state_reason === "not_planned") continue;
    const nomes = (atual.labels ?? []).map((l) => l.name);
    // Rótulos postos à mão ficam; só o de severidade é nosso.
    const novos = [...new Set([...nomes.filter((n) => n !== "critica" && n !== "alta"), ...labels])];
    const mudou = atual.title !== title || atual.body !== body || [...novos].sort().join() !== [...nomes].sort().join();
    if (atual.state === "closed") acoes.push({ tipo: "reabrir", number: atual.number, title, body, labels: novos });
    else if (mudou) acoes.push({ tipo: "atualizar", number: atual.number, title, body, labels: novos });
  }
  for (const i of daOrigem) if (i.state === "open" && !vistas.has(i.number)) acoes.push({ tipo: "fechar", number: i.number, title: i.title });
  return acoes;
}

function api(metodo, caminho, dados) {
  const args = ["api", "-X", metodo, `repos/${process.env.GITHUB_REPOSITORY}/${caminho}`];
  if (dados) args.push("--input", "-");
  const saida = execFileSync("gh", args, { input: dados ? JSON.stringify(dados) : undefined, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return saida ? JSON.parse(saida) : null;
}

export function buscarIssues() {
  const todas = [];
  for (let pagina = 1; ; pagina++) {
    const lote = api("GET", `issues?state=all&labels=${LABEL}&per_page=100&page=${pagina}`);
    // Só confia na marca em issue aberta pelo próprio robô.
    todas.push(...lote.filter((i) => !i.pull_request && i.user?.login === "github-actions[bot]"));
    if (lote.length < 100) return todas;
  }
}

function garantirRotulos() {
  const existentes = new Set(api("GET", "labels?per_page=100").map((l) => l.name));
  for (const [name, color, description] of [
    [LABEL, "5319e7", "Achado da pipeline de segurança"],
    ["critica", "b60205", "Severidade crítica"],
    ["alta", "d93f0b", "Severidade alta"],
  ])
    if (!existentes.has(name)) api("POST", "labels", { name, color, description });
}

function main() {
  const simular = process.argv.includes("--simular");
  const [origem, ...arquivos] = process.argv.slice(2).filter((a) => a !== "--simular");
  if (!Object.hasOwn(ORIGENS, origem ?? "") || arquivos.length === 0) throw new Error(`uso: issues-achados.mjs <${Object.keys(ORIGENS).join("|")}> <arquivo.json>...`);

  // Arquivo ausente ou inválido derruba a execução aqui, antes de fechar qualquer issue por engano.
  const achados = ORIGENS[origem](arquivos.map((a) => JSON.parse(readFileSync(a, "utf8"))));
  if (simular) {
    for (const a of achados) console.log(`[${NIVEIS[a.nivel]}] ${a.titulo}`);
    return;
  }
  garantirRotulos();
  const acoes = planejar(origem, achados, buscarIssues());
  for (const { tipo, number, ...d } of acoes) {
    if (tipo === "criar") api("POST", "issues", d);
    else if (tipo === "atualizar") api("PATCH", `issues/${number}`, d);
    else if (tipo === "reabrir") api("PATCH", `issues/${number}`, { ...d, state: "open" });
    else {
      api("POST", `issues/${number}/comments`, { body: "O achado não apareceu mais na varredura da `main`." });
      api("PATCH", `issues/${number}`, { state: "closed", state_reason: "completed" });
    }
    console.log(`${tipo}: ${number ? `#${number} ` : ""}${d.title}`);
  }
  console.log(`${origem}: ${achados.length} achado(s), ${acoes.length} mudança(s)`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
