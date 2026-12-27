#!/usr/bin/env bash
# Baixa um scanner (trivy | gitleaks) da release oficial e confere o SHA-256 fixado em scanners.sha256.
# Usamos o binário, e não a action pronta, para que uma tag trocada no repositório de origem não rode aqui.
# Para atualizar: troque a versão abaixo e o hash em scanners.sha256.
set -euo pipefail

TRIVY_VERSION=0.77.0
GITLEAKS_VERSION=8.30.1

tool="${1:?uso: instalar-scanner.sh trivy|gitleaks [destino]}"
dest="${2:-$HOME/.local/bin}"
here="$(cd "$(dirname "$0")" && pwd)"

case "$tool" in
  trivy)
    file="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${file}" ;;
  gitleaks)
    file="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${file}" ;;
  *) echo "scanner desconhecido: $tool" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$file" "$url"
(cd "$tmp" && grep " ${file}\$" "$here/scanners.sha256" | sha256sum -c -)
mkdir -p "$dest"
tar -xzf "$tmp/$file" -C "$dest" "$tool"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$dest" >> "$GITHUB_PATH"; fi
