import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { enviar, montar } from "../scripts/enviar-painel.mjs";
import { semTrechos } from "../scripts/sem-trechos.mjs";

const issue = (number, over = {}) => ({
  number,
  title: `Biblioteca: atualizar p${number}`,
  body: "texto\n<!-- achado:bibliotecas:p -->",
  state: "open",
  created_at: "2026-12-26T00:00:00Z",
  closed_at: null,
  labels: [{ name: "seguranca" }, { name: "alta" }, { name: "cliente-x" }],
  user: { login: "github-actions[bot]", email: "x" },
  html_url: "https://github.com/dono/repo/issues/1",
  assignee: { login: "pessoa" },
  ...over,
});

test("vão só os campos combinados: sem repositório, pessoas nem rótulos do projeto", () => {
  const { issues } = montar([issue(1), issue(2, { body: "escrita por alguém" })]);
  assert.equal(issues.length, 1);
  assert.deepEqual(Object.keys(issues[0]).sort(), ["body", "closed_at", "created_at", "labels", "number", "state", "state_reason", "title"]);
  assert.deepEqual(issues[0].labels, ["seguranca", "alta"]);
  assert.doesNotMatch(JSON.stringify(issues), /dono|pessoa|cliente-x/);
});

test("acima do limite, ficam as abertas e as mais recentes", () => {
  const { issues } = montar(Array.from({ length: 600 }, (_, i) => issue(i + 1, i < 10 ? {} : { state: "closed", closed_at: "2026-12-26T01:00:00Z" })));
  assert.equal(issues.length, 500);
  assert.equal(issues.filter((i) => i.state === "open").length, 10);
  assert.ok(issues.some((i) => i.number === 600));
});

test("mensagem volta ao texto da regra e o trecho do código some", () => {
  const json = { results: [{ check_id: "r.a", path: "a.ts", start: { line: 3 }, end: {}, extra: { severity: "ERROR", message: "Senha hunter2 no código", lines: "s = 'hunter2'", metavars: { $S: { abstract_content: "hunter2" } }, metadata: { impact: "HIGH", confidence: "HIGH", outra: 1 } } }, { check_id: "r.b", path: "b.ts", start: { line: 1 }, extra: { severity: "ERROR", message: "hunter2" } }] };
  const sarif = { runs: [{ tool: { driver: { rules: [{ id: "r.a", fullDescription: { text: "Senha $S no código" } }] } } }] };
  const saida = semTrechos(json, sarif);
  assert.doesNotMatch(JSON.stringify(saida), /hunter2/);
  assert.equal(saida.results[0].extra.message, "Senha $S no código");
  assert.equal(saida.results[1].extra.message, "Veja a regra r.b.");
});

test("envio: repete quando o painel está ocupado e desiste quando o código é recusado", async () => {
  const respostas = [503, 409, 200, 401];
  const vistos = [];
  const srv = createServer((req, res) => {
    vistos.push(req.headers.authorization);
    req.resume();
    const status = respostas.shift();
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(status === 200 ? { criados: 1, atualizados: 0 } : { erro: "recusado" }));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  assert.deepEqual(await enviar({ issues: [] }, "abc", { url, esperar: 1 }), { criados: 1, atualizados: 0 });
  await assert.rejects(enviar({ issues: [] }, "abc", { url, esperar: 1 }), /recusado/);
  assert.equal(vistos.length, 4);
  assert.equal(vistos[0], "Bearer abc");
  srv.close();
});
