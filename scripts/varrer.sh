#!/usr/bin/env bash
# Varre o projeto e deixa um arquivo por verificação no destino: codigo.json, bibliotecas.json e segredos.json.
# Uma ferramenta que quebra não impede as outras, mas deixa a execução vermelha: sem isso, "nada encontrado" enganaria.
set -uo pipefail

destino="${1:?uso: varrer.sh pasta-de-destino}"
aqui="$(cd "$(dirname "$0")" && pwd)"
regras_b2sec="$(cd "$aqui/../regras" && pwd)"
resumo="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$destino" "$tmp/bin" "$tmp/saida"
export PATH="$tmp/bin:$PATH"

SEMGREP_IMAGE=semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402
# Regras públicas do Semgrep, baixadas direto da origem num commit fixo: regra nova não muda o resultado de surpresa.
SEMGREP_RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3

codigo() {
  git init -q "$tmp/regras" &&
    git -C "$tmp/regras" fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$SEMGREP_RULES_COMMIT" &&
    git -C "$tmp/regras" checkout -q FETCH_HEAD || return 1
  # O app em Dart é coberto pelas nossas regras; as públicas cobrem o código nativo e o backend, se houver.
  local r args=(--config "$1/flutter.yml")
  for r in java kotlin swift javascript typescript python dockerfile; do args+=(--config "$2/$r"); done
  args+=(--metrics off --disable-version-check --severity ERROR
    --json-output "$3/semgrep.json" --sarif-output "$3/semgrep.sarif")
  if command -v semgrep > /dev/null; then
    semgrep scan "${args[@]}" > /dev/null
  else
    docker run --rm -v "$PWD:/src:ro" -v "$regras_b2sec:/regras-b2sec:ro" -v "$tmp/regras:/regras:ro" -v "$tmp/saida:/saida" \
      -w /src -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
      "$SEMGREP_IMAGE" semgrep scan "${args[@]}" > /dev/null
  fi || return 1
  node "$aqui/sem-trechos.mjs" "$tmp/saida/semgrep.json" "$tmp/saida/semgrep.sarif" "$destino/codigo.json"
}

bibliotecas() {
  "$aqui/instalar-scanner.sh" trivy "$tmp/bin" > /dev/null || return 1
  if [ -f .trivyignore.yaml ]; then export TRIVY_IGNOREFILE=.trivyignore.yaml; fi
  trivy fs --quiet --include-dev-deps --scanners vuln,misconfig \
    --format json --output "$tmp/saida/bibliotecas.json" . && mv "$tmp/saida/bibliotecas.json" "$destino/"
}

segredos() {
  "$aqui/instalar-scanner.sh" gitleaks "$tmp/bin" > /dev/null || return 1
  local config="$regras_b2sec/gitleaks.toml"
  if [ -f .gitleaks.toml ]; then config=.gitleaks.toml; fi # a configuração do projeto, quando existe, vale mais
  # --redact vale também para o arquivo: o valor do segredo nunca sai daqui.
  gitleaks git --no-banner --redact --exit-code 0 --config "$config" --report-format json \
    --report-path "$tmp/saida/segredos.json" . || return 1
  # O Gitleaks pula arquivo binário, e a chave que assina o app é um deles. A de depuração é igual para todo mundo.
  git log --all --diff-filter=A --format='commit %H' --name-only -- '*.jks' '*.keystore' '*.p12' '*.pfx' |
    jq -Rn '[foreach inputs as $l (""; if $l | startswith("commit ") then $l[7:] else . end; {l: $l, c: .})
      | select(.l != "" and (.l | startswith("commit ") | not) and (.l | test("(^|/)debug\\.keystore$") | not))
      | {RuleID: "chave-de-assinatura", File: .l, StartLine: 1, Commit: .c}]' > "$tmp/saida/chaves.json" &&
    jq -s add "$tmp/saida/segredos.json" "$tmp/saida/chaves.json" > "$destino/segredos.json"
}

falhas=()
if command -v semgrep > /dev/null; then codigo "$regras_b2sec" "$tmp/regras" "$tmp/saida"; else codigo /regras-b2sec /regras /saida; fi || falhas+=("código")
bibliotecas || falhas+=("bibliotecas")
segredos || falhas+=("segredos")

{
  echo "## Pipeline Segura"
  for origem in codigo bibliotecas segredos; do
    [ -f "$destino/$origem.json" ] || continue
    echo
    echo "### ${origem^}"
    node "$aqui/issues-achados.mjs" "$origem" "$destino/$origem.json" --simular | sed 's/^/- /' | tee "$tmp/$origem.txt"
    [ -s "$tmp/$origem.txt" ] || echo "Nada crítico ou alto."
  done
  # Sem a trava de versões, as bibliotecas não são conferidas: silêncio aqui pareceria aprovação.
  if git ls-files | grep -cE '(^|/)pubspec\.yaml$' > /dev/null && ! git ls-files | grep -cE '(^|/)pubspec\.lock$' > /dev/null; then
    printf '\n> O `pubspec.lock` não está no repositório, então as bibliotecas do Flutter não foram conferidas. Em aplicativo, ele deve ir para o Git.\n'
  fi
  if [ ${#falhas[@]} -gt 0 ]; then printf '\n> Não terminou: %s. Veja o log desta execução.\n' "${falhas[*]}"; fi
} >> "$resumo"

if [ ${#falhas[@]} -gt 0 ]; then echo "::error::Verificação que não terminou: ${falhas[*]}"; exit 1; fi
criticos="$(cat "$tmp"/*.txt | grep -c '^- \[crítica\]')"
echo "Achados críticos: $criticos"
if [ "${BLOQUEAR:-false}" = true ] && [ "$criticos" -gt 0 ]; then echo "::error::$criticos achado(s) crítico(s). Veja o resumo da execução."; exit 1; fi
exit 0
