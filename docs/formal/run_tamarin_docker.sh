#!/usr/bin/env bash
# Reproducible Tamarin Prover verification script for Aether-Helix (Stage 8 §4)
# Runs docs/formal/helix_v76.spthy via digest-pinned Docker image or local tamarin-prover.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODEL="docs/formal/helix_v76.spthy"
# Immutable multi-arch (amd64 + arm64) Nix-built Tamarin Prover 1.10.0 digest (OP-09).
DEFAULT_TAMARIN_IMAGE="docker.io/lmandrelli/tamarin-prover:1.10.0@sha256:a2e869bbe395f258f124fe17d701f0ab9f00144159937f066b2469405e892773"
TAMARIN_IMAGE="${TAMARIN_IMAGE:-${DEFAULT_TAMARIN_IMAGE}}"

if [[ ! "${TAMARIN_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "ERROR: TAMARIN_IMAGE must be pinned by immutable @sha256:<64-hex> digest (got '${TAMARIN_IMAGE}')" >&2
  exit 1
fi

LOG_FILE="$(mktemp)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[Aether-Helix Formal] Verifying ${MODEL}..."

LEMMAS=(
  Sanity_Executable_HLC9_And_HLX9
  L1_Secrecy_K_C2S_PQ_Gating
  L2_Injective_Agreement_Client_Server
  L3_Forward_Secrecy
  L4_KCI_Resistance_Pinned_Spub
  L5_SPQR_v2_Post_Compromise_Security
  L6_Conflux_AttachTag_Authenticity
  L7_Reality_AuthedCert_KeyShare_Binding
)

run_tamarin_lemma() {
  local lemma="$1"
  echo "[Aether-Helix Formal] Proving Helper_LongTerm_Secrecy + ${lemma}..."
  if command -v tamarin-prover >/dev/null 2>&1; then
    tamarin-prover +RTS -N2 -M5G -RTS --prove=Helper_LongTerm_Secrecy --prove="${lemma}" "${REPO_ROOT}/${MODEL}"
  else
    docker run --rm \
      --network=none \
      --cap-drop=ALL \
      --security-opt=no-new-privileges \
      -v "${REPO_ROOT}:/work:ro" \
      -w /work \
      "${TAMARIN_IMAGE}" \
      tamarin-prover +RTS -N2 -M5G -RTS --prove=Helper_LongTerm_Secrecy --prove="${lemma}" "${MODEL}"
  fi
}

if ! command -v tamarin-prover >/dev/null 2>&1 && ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Neither 'tamarin-prover' nor 'docker' is installed on PATH." >&2
  echo "Install Tamarin 1.10+ or Docker and re-run: bash docs/formal/run_tamarin_docker.sh" >&2
  exit 1
fi

for L in "${LEMMAS[@]}"; do
  run_tamarin_lemma "${L}" | tee -a "${LOG_FILE}"
done

if grep -qE "falsified \(" "${LOG_FILE}"; then
  echo "ERROR: Tamarin reported one or more falsified lemmas!" >&2
  exit 1
fi
if grep -q "analysis incomplete" "${LOG_FILE}"; then
  echo "ERROR: Tamarin proof analysis incomplete!" >&2
  exit 1
fi
VERIFIED_COUNT="$(grep -cE "^[[:space:]]+(Sanity_|L[1-7]_).*verified \(" "${LOG_FILE}" || true)"
echo "[Aether-Helix Formal] Tamarin verified ${VERIFIED_COUNT}/8 target lemmas."
if (( VERIFIED_COUNT < 8 )); then
  echo "ERROR: expected at least 8 verified target lemmas in ${MODEL}, got ${VERIFIED_COUNT}" >&2
  exit 1
fi
