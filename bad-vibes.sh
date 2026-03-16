#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${ROOT_DIR}/.venv"
PYTHON_BIN="${PYTHON_BIN:-python3}"
STAMP_FILE="${VENV_DIR}/.bad-vibes-installed"

if [[ ! -d "${VENV_DIR}" ]]; then
  "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

if [[ ! -f "${STAMP_FILE}" ]] || [[ "${ROOT_DIR}/pyproject.toml" -nt "${STAMP_FILE}" ]]; then
  python -m pip install --upgrade pip >/dev/null
  python -m pip install -e "${ROOT_DIR}" >/dev/null
  touch "${STAMP_FILE}"
fi

exec python -m bad_vibes.cli "$@"
