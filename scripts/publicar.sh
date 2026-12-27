#!/usr/bin/env bash
# Faz a v1, que todos os projetos usam, apontar para um commit da main. Só anda se os testes desse commit passaram.
# Quem roda precisa ser administrador do repositório: a tag é protegida.
#   publicar.sh             publica o último commit da main
#   publicar.sh <commit>    publica ou volta para esse commit
set -euo pipefail
repo=b2sec/pipeline-segura
git fetch -q origin main
commit="$(git rev-parse --verify "${1:-origin/main}^{commit}")"
git merge-base --is-ancestor "$commit" origin/main || { echo "O commit $commit não está na main." >&2; exit 1; }

testes="$(gh api "repos/$repo/actions/workflows/teste.yml/runs?head_sha=$commit&branch=main&event=push&per_page=1" --jq '.workflow_runs[0].conclusion // "sem resultado"')"
[ "$testes" = success ] || { echo "Os testes de $commit não passaram ($testes). A v1 não mudou." >&2; exit 1; }

antes="$(git ls-remote origin refs/tags/v1 | cut -f1)"
if [ -n "$antes" ]; then
  git push --force-with-lease="refs/tags/v1:$antes" origin "$commit:refs/tags/v1"
  echo "v1 agora é $commit. Para voltar: scripts/publicar.sh $antes"
else
  git push origin "$commit:refs/tags/v1"
  echo "v1 criada em $commit."
fi
