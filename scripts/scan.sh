#!/usr/bin/env bash
# Usage: scripts/scan.sh <secrets|sast|deps|image|dast>
# Exits 0 when the scan completed, whatever it found: security/gate.py judges the findings.
set -euo pipefail

readonly GITLEAKS=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
readonly SEMGREP=semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402
readonly TRIVY=ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
readonly ZAP=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
readonly APP_IMAGE=ledgerline:scan

usage() {
  echo "usage: scripts/scan.sh <secrets|sast|deps|image|dast>" >&2
  exit 64
}

die() {
  echo "scan.sh: $*" >&2
  exit 1
}

cleanup() {
  if [[ -n ${dast_name:-} ]]; then
    docker rm --force --volumes "$dast_name-zap" "$dast_name-app" >/dev/null 2>&1 || true
    docker network rm "$dast_name" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}

build_image() {
  docker build --tag "$APP_IMAGE" . >&2
}

trivy() {
  docker run --rm --volume ledgerline-trivy-cache:/root/.cache/trivy "$@" >"$work/report"
  # Trivy exits 0 even when it could not parse the lockfile or the image.
  grep -q '"Target"' "$work/report" || die "Trivy found nothing it could scan"
}

readonly TRIVY_FLAGS=(--scanners vuln --format json --no-progress --skip-version-check --disable-telemetry)

scan_secrets() {
  [[ $(git rev-parse --is-shallow-repository) == false ]] ||
    die "secrets needs a git repository with its full history, not a shallow clone"
  docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$PWD:/repo:ro" \
    --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/repo \
    "$GITLEAKS" git /repo --redact --no-banner --exit-code 0 \
    --report-format json --report-path - >"$work/report"
}

semgrep() {
  docker run --rm --volume "$PWD:/src:ro" --workdir /src \
    --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/src \
    "$SEMGREP" semgrep "$@"
}

scan_sast() {
  docker run --rm --network none --volume "$PWD:/src:ro" --workdir /src \
    "$SEMGREP" python3 security/check_semgrep_rules.py >&2
  semgrep scan --metrics off --disable-version-check --json \
    --exclude /security/semgrep/sql-string-building.py \
    --exclude /security/semgrep/unescaped-markup.py \
    --exclude /security/semgrep/unescaped-template-output.html \
    --config p/python --config p/flask --config p/owasp-top-ten \
    --config p/dockerfile --config p/github-actions --config security/semgrep \
    . >"$work/report"
}

scan_deps() {
  [[ -f uv.lock ]] || die "uv.lock is missing"
  trivy --volume "$PWD/uv.lock:/src/uv.lock:ro" --volume "$PWD/pyproject.toml:/src/pyproject.toml:ro" \
    "$TRIVY" fs "${TRIVY_FLAGS[@]}" /src
}

# Trivy reads a saved archive: mounting the Docker socket would give it root on the host.
scan_image() {
  build_image
  docker save --output "$work/ledgerline-scan.tar" "$APP_IMAGE"
  trivy --volume "$work/ledgerline-scan.tar:/ledgerline-scan.tar:ro" \
    "$TRIVY" image "${TRIVY_FLAGS[@]}" --input /ledgerline-scan.tar
}

wait_for_app() {
  local probe="import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
  for _ in {1..30}; do
    docker exec "$dast_name-app" python -c "$probe" 2>/dev/null && return
    sleep 1
  done
  docker logs "$dast_name-app" >&2
  die "the app did not become healthy"
}

scan_dast() {
  local status=0
  build_image
  dast_name="ledgerline-dast-$$"
  # Internal: neither container can reach anything but the other.
  docker network create --internal "$dast_name" >/dev/null
  docker run --detach --name "$dast_name-app" --network "$dast_name" --network-alias portal \
    --env INVOICE_PORTAL_PAYMENT_SIGNING_KEY="$(openssl rand -hex 32)" \
    "$APP_IMAGE" >/dev/null
  wait_for_app
  # -silent stops ZAP updating its add-ons, which would undo the version pin.
  docker run --name "$dast_name-zap" --network "$dast_name" --entrypoint sh "$ZAP" \
    -c 'mkdir /zap/wrk && exec zap-baseline.py "$@"' sh \
    -t http://portal:8000/ -J zap.json -z -silent >&2 || status=$?
  # 1 and 2 mean alerts were raised; anything higher means the scan did not complete.
  ((status <= 2)) || die "ZAP failed with exit code $status"
  docker cp "$dast_name-zap:/zap/wrk/zap.json" "$work/report" >/dev/null
}

[[ $# -eq 1 ]] || usage
case $1 in
  secrets) report=reports/gitleaks.json ;;
  sast) report=reports/semgrep.json ;;
  deps) report=reports/trivy-deps.json ;;
  image) report=reports/trivy-image.json ;;
  dast) report=reports/zap.json ;;
  *) usage ;;
esac

cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
mkdir -p reports
# A failed scan must not leave an earlier report for the gate to trust.
rm -f "$report"
work=$(mktemp -d "$PWD/reports/.scan.XXXXXX")
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Reports come back over stdout or docker cp, never a writable mount, so they belong to
# the calling user on Linux too, where container and host user IDs differ.
"scan_$1"
[[ -s "$work/report" ]] || die "the scanner wrote no report"
mv "$work/report" "$report"
echo "scan.sh: wrote $report" >&2
