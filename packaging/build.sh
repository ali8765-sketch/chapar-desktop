#!/bin/bash
# Builds everything into dist/: the .deb, the Windows setup and SHA256SUMS. Needs only Docker.
#
# The names that must not be in the public source come from build.env (see build.env.example) or, in GitHub
# Actions, from the environment. Usage: packaging/build.sh 0.1.0 [linux|windows|all]
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: packaging/build.sh VERSION [linux|windows|all]}
what=${2:-all}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "the version must look like 1.2.3" >&2; exit 1; }
env_file=${CHAPAR_BUILD_ENV:-build.env}
if [ -f "$env_file" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$env_file"
  set +a
fi
for name in CHAPAR_API_BASE CHAPAR_ALLOWED_HOSTS CHAPAR_GOOGLE_CLIENT_ID CHAPAR_GOOGLE_CLIENT_SECRET CHAPAR_REPO; do
  [ -n "${!name:-}" ] || { echo "$name is not set (copy build.env.example to build.env)" >&2; exit 1; }
  export "${name?}"
done
export VERSION=$version WHAT=$what
echo "== build environment"
docker build -q -t chapar-desktop-builder:1 -f packaging/builder.Dockerfile packaging
mkdir -p dist
docker run --rm \
  -e VERSION -e WHAT -e CHAPAR_API_BASE -e CHAPAR_ALLOWED_HOSTS -e CHAPAR_GOOGLE_CLIENT_ID \
  -e CHAPAR_GOOGLE_CLIENT_SECRET -e CHAPAR_REPO -e OWNER="$(id -u):$(id -g)" \
  -v "$PWD:/src:ro" -v "$PWD/dist:/out" \
  -v chapar-go-mod:/go/pkg/mod -v chapar-go-build:/root/.cache/go-build \
  chapar-desktop-builder:1 bash packaging/build-inside.sh
echo "== done: dist/"
ls -lh dist
