#!/usr/bin/env bash
# Launch the MPI analyzer for the Python test harnesses.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
binary="${LOG_ANALYZER_MPI_BIN:-${root}/build/log_analyzer_mpi}"
ranks="${MPI_RANKS:-2}"

if [[ ! -x "${binary}" ]]; then
    echo "error: missing MPI analyzer ${binary}" >&2
    exit 2
fi

extra=()
if [[ "$(id -u)" -eq 0 ]]; then
    extra+=(--allow-run-as-root)
fi
if [[ -n "${MPI_EXTRA_ARGS:-}" ]]; then
    # Word splitting is intentional for flags such as "--bind-to none".
    read -r -a user_extra <<< "${MPI_EXTRA_ARGS}"
    extra+=("${user_extra[@]}")
fi

exec mpirun -n "${ranks}" "${extra[@]}" "${binary}" "$@"
