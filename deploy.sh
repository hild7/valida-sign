#!/usr/bin/env bash
# Atualiza/implanta o valida-sign a partir de um tag do git (rode na LXC, dentro do clone).
#   ./deploy.sh              -> lista os tags disponíveis
#   ./deploy.sh v0.1.0       -> implanta esse tag
# Reverter = rodar de novo com o tag anterior.
set -euo pipefail
cd "$(dirname "$0")"

if [ $# -ne 1 ]; then
  git fetch --tags --quiet
  echo "Uso: ./deploy.sh <tag>"
  echo "Tags disponíveis:"
  git tag --sort=-v:refname | head -10
  exit 1
fi
TAG="$1"

[ -f .env ] || { echo "ERRO: falta o .env (copie de .env.example e preencha)."; exit 1; }
perm=$(stat -c %a .env)
[ "$perm" = "600" ] || { echo "Ajustando permissão do .env para 600"; chmod 600 .env; }

# Lê chaves avulsas, sem "source": o shell removeria as aspas do JSON de tokens e essa variável
# teria precedência sobre o .env no docker compose.
env_get() {
  sed -n "s/^$1=//p" .env | tail -n 1 | tr -d '\r' | sed -e 's/[[:space:]]#.*$//' -e 's/^["\x27]//' -e 's/["\x27]$//'
}
VERAPDF_SHA256=$(env_get VERAPDF_SHA256)
[ -n "$VERAPDF_SHA256" ] || { echo "ERRO: VERAPDF_SHA256 vazio no .env."; exit 1; }
if [ "$(env_get VALIDA_AUTH_ENABLED)" != "true" ]; then
  echo "AVISO: login desligado (VALIDA_AUTH_ENABLED != true)."
fi
case "$(env_get VALIDA_AUTH_TOKENS)" in *troque-por*) echo "ERRO: troque o token de exemplo no .env."; exit 1;; esac

# Só implanta código idêntico ao do GitHub, no tag pedido
git fetch --tags --quiet
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || { echo "ERRO: tag '$TAG' não existe."; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "ERRO: há alterações locais no código; descarte-as (git checkout -- .) e rode de novo."; exit 1
fi
git checkout --quiet "$TAG"
echo "Código em: $(git describe --tags) ($(git rev-parse --short HEAD))"

export VALIDA_VERSION="$TAG"
docker compose up -d --build

PORT=$(env_get VALIDA_HOST_PORT)
PORT="${PORT:-18642}"
echo -n "Aguardando a aplicação"
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    echo; echo "OK: valida-sign $TAG no ar em http://127.0.0.1:${PORT}"; exit 0
  fi
  echo -n "."; sleep 2
done
echo; echo "ERRO: não respondeu em 60 s. Veja: docker compose logs --tail=50"; exit 1
