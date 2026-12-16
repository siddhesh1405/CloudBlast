#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
port="${1:-8010}"

if (( $# > 1 )); then
  echo "Usage: bash launch-research.sh [port]" >&2
  exit 2
fi

if [[ ! -f "$project_dir/dashboard/dist/index.html" ]]; then
  echo "Build the dashboard first: cd dashboard && npm run build" >&2
  exit 1
fi

cd "$project_dir/discovery"
exec python3 -u dashboard_server.py \
  --port "$port" \
  --regions eu-north-1 \
  --scan-interval-seconds 60 \
  --include-iam-inventory \
  --include-iam-instance-profiles \
  --include-audit-evidence \
  --lambda-errors-threshold 1 \
  --include-s3-request-metrics \
  --report "monitoring/research-demo/port-$port/reports/live.json"
