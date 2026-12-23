#!/usr/bin/env bash
# mcp-to-totalai: MCP servers found in Qualys VMDR -> TotalAI MCP assets + TotalAI scans.
# See README.md.  Credentials: .env next to this script (copy .env.example), or ENV_FILE=<file>.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$HERE/tool/mcp_detect_to_scan.py"
PY="${PYTHON:-python3}"
ENV_FILE="${ENV_FILE:-$HERE/.env}"

usage() {
  cat <<'USAGE'
Usage: ./run.sh <command> [options] [CSV]

  check    read-only: test the credentials and Qualys API access (run this first)
  plan     read-only: find MCP servers, write out/mcp-<date-time>.csv
  apply    create the TotalAI MCP assets + launch the scans for the newest CSV in out/
  status   refresh scan status in the newest CSV in out/

Examples:
  ./run.sh check
  ./run.sh plan
  ./run.sh plan --ips 10.0.1.0-10.0.1.255          only some hosts
  ./run.sh plan --scanner-tag MyScanners           internal scanners by tag
  ./run.sh plan --fresh                            start over instead of resuming an interrupted plan
  ./run.sh apply                                   asks before writing to TotalAI
  ./run.sh apply out/mcp-20261203-101500.csv -y    a specific CSV, no prompt
  ./run.sh status

Options per command: ./run.sh <command> -h   (advanced: --help-all)
Version: ./run.sh --version   (changes: CHANGELOG.md)
Credentials: .env next to this script, or ENV_FILE=/path/to/file ./run.sh ...
USAGE
}

command -v "$PY" >/dev/null 2>&1 || { echo "ERROR: $PY not found - install Python 3.9 or later" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null \
  || { echo "ERROR: Python 3.9 or later is required (found: $("$PY" -V 2>&1))" >&2; exit 1; }

cmd="${1:-}"
case "$cmd" in
  check|plan|apply|status) shift ;;
  ""|-h|--help|help) usage; exit 0 ;;
  -V|--version|version) exec "$PY" "$TOOL" --version ;;
  *) echo "ERROR: unknown command '$cmd'" >&2; usage >&2; exit 2 ;;
esac

extra=()
if [[ " $* " != *" --env-file"* && " $* " != *" -h "* && " $* " != *" --help"* ]]; then
  if [[ -f "$ENV_FILE" ]]; then
    perms="$(ls -l "$ENV_FILE" | cut -c5-10)"
    [[ "$perms" == "------" ]] || echo "WARNING: $ENV_FILE is readable by other users - run: chmod 600 \"$ENV_FILE\"" >&2
    extra=(--env-file "$ENV_FILE")
  elif [[ -z "${QUALYS_USER:-}${QUALYS_USERNAME:-}" ]]; then
    echo "ERROR: no credentials. Copy .env.example to .env and fill it in:" >&2
    echo "         cp \"$HERE/.env.example\" \"$HERE/.env\" && chmod 600 \"$HERE/.env\"" >&2
    exit 1
  fi
fi

exec "$PY" "$TOOL" "$cmd" ${extra[@]+"${extra[@]}"} "$@"
