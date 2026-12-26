#!/usr/bin/env bash
# Reproducible Tamarin Prover verification script for Aether-Helix (Stage 8 §4)
# Runs docs/formal/helix_v76.spthy either via pinned Docker image or local tamarin-prover.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODEL="docs/formal/helix_v76.spthy"
TAMARIN_IMAGE="${TAMARIN_IMAGE:-ghcr.io/tamarin-prover/tamarin-prover:1.10.0}"

echo "[Aether-Helix Formal] Verifying ${MODEL}..."

if command -v tamarin-prover >/dev/null 2>&1; then
  echo "[Aether-Helix Formal] Using local $(tamarin-prover --version | head -n 1)"
  tamarin-prover --prove "${REPO_ROOT}/${MODEL}"
elif command -v docker >/dev/null 2>&1; then
  echo "[Aether-Helix Formal] Using pinned Docker image ${TAMARIN_IMAGE}"
  docker run --rm \
    -v "${REPO_ROOT}:/work:ro" \
    -w /work \
    "${TAMARIN_IMAGE}" \
    tamarin-prover --prove "${MODEL}"
else
  echo "ERROR: Neither 'tamarin-prover' nor 'docker' is installed on PATH." >&2
  echo "Install Tamarin 1.10+ or Docker and re-run: bash docs/formal/run_tamarin_docker.sh" >&2
  exit 1
fi
