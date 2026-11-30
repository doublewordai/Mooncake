#!/usr/bin/env bash
# Rebuild the dummy-client pre-release from another source ref, e.g. after doublewordai/Mooncake#3 merges:
#   scripts/dw/rebuild-dummy-client.sh dw/v0.3.14 2
# Merges origin/<source-ref> into dw/dummy-client-build, sets VERSION=0.3.14+dummyclient<N> and
# TAG=v0.3.14-dw-dummyclient<N>, commits and pushes. The push runs build-dummy-client-release.yaml, which builds
# the CUDA 13, non-CUDA and ROCm assets and publishes the pre-release once dw-fork-ci.yaml has passed on the
# source commit. Run it from a clean clone of the fork.
set -euo pipefail
src="${1:?usage: $0 <source-ref> <build-number>}"
n="${2:?usage: $0 <source-ref> <build-number>}"
[[ "$n" =~ ^[0-9]+$ ]] || { echo "build number must be an integer" >&2; exit 1; }
git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 1; }
git fetch origin "+refs/heads/dw/*:refs/remotes/origin/dw/*"
git checkout -B dw/dummy-client-build origin/dw/dummy-client-build
TRAILERS=$'\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\nClaude-Session: https://claude.ai/code/session_01TY2d8xXdkXtZPA2tY2nak1'
git merge --no-ff -m "Merge ${src} into dw/dummy-client-build${TRAILERS}" "origin/${src}"
base=$(sed -n 's/^version = "\(.*\)"/\1/p' mooncake-wheel/pyproject.toml)
cat > .github/dw-dummy-client-release.env <<EOF
# Read by .github/workflows/build-dummy-client-release.yaml. scripts/dw/rebuild-dummy-client.sh rewrites it.
VERSION=${base}+dummyclient${n}
TAG=v${base}-dw-dummyclient${n}
SOURCE_REF=${src}
EOF
git add .github/dw-dummy-client-release.env
git commit -m "Test-only: build ${base}+dummyclient${n} from ${src}${TRAILERS}"
git push origin dw/dummy-client-build
echo "Pushed. Watch: gh run list -R doublewordai/Mooncake --workflow build-dummy-client-release.yaml --limit 1"
