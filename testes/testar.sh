#!/usr/bin/env bash
# Roda a varredura de verdade nos dois apps de exemplo. No "ruim", cada verificação tem que achar o seu problema;
# no "bom", nada pode aparecer. É a trava contra regra quebrada ou alarme falso antes de a v1 andar.
set -euo pipefail
aqui="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

varrer() {
  export TRIVY_CACHE_DIR="$tmp/trivy-$1" # duas varreduras ao mesmo tempo não podem gravar a mesma base do Trivy
  "$aqui/app-de-exemplo.sh" "$1" "$tmp/$1"
  (cd "$tmp/$1" && GITHUB_STEP_SUMMARY="$tmp/$1.md" "$aqui/../scripts/varrer.sh" "$tmp/achados-$1" > "$tmp/$1.log" 2>&1) ||
    { cat "$tmp/$1.log"; echo "a varredura do app $1 não terminou"; return 1; }
  { grep -E '^- \[' "$tmp/$1.md" || true; } | LC_ALL=C sort > "$tmp/$1.txt"
}
varrer ruim & ruim=$!
varrer bom & bom=$!
# Com bloquear, achado crítico precisa reprovar.
bloquear() {
  export TRIVY_CACHE_DIR="$tmp/trivy-bloquear"
  "$aqui/app-de-exemplo.sh" ruim "$tmp/bloquear"
  cd "$tmp/bloquear"
  if BLOQUEAR=true GITHUB_STEP_SUMMARY=/dev/null "$aqui/../scripts/varrer.sh" "$tmp/achados-bloquear" > "$tmp/bloquear.log" 2>&1; then echo "bloquear não reprovou"; return 1; fi
  grep -q 'achado(s) crítico(s)' "$tmp/bloquear.log" || { cat "$tmp/bloquear.log"; echo "reprovou pelo motivo errado"; return 1; }
}
bloquear & bloquear=$!
wait "$ruim"; wait "$bom"; wait "$bloquear"

diff -u "$aqui/esperado.txt" "$tmp/ruim.txt" || { echo "o app ruim não deu o resultado esperado (linhas com - faltaram, com + sobraram)"; exit 1; }
[ ! -s "$tmp/bom.txt" ] || { echo "alarme falso no app bom:"; cat "$tmp/bom.txt"; exit 1; }
# Nem o código nem o valor do segredo podem sair da varredura.
! grep -rE 'Exemplo123|ghp_|0123456789abcdef|auth_token' "$tmp"/achados-ruim "$tmp"/ruim.md || { echo "trecho do código vazou nos achados"; exit 1; }

echo "tudo certo: $(wc -l < "$tmp/ruim.txt") problemas achados no app ruim, nenhum no bom"
