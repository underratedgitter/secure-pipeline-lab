#!/usr/bin/env bash
# Usage: scripts/scan.sh <secrets|sast|deps|image|dast>
# Exits 0 when the scan completed, whatever it found: security/gate.py judges the findings.
# Builds and scanners can print secrets, so their own output is hidden. To read it, locally only,
# name a file for it: SCAN_LOG=/tmp/scan.log scripts/scan.sh image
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
  echo "scan.sh: $*" >&4
  exit 1
}

cleanup() {
  local status=$?
  if [[ -n ${dast_name:-} ]]; then
    docker rm --force --volumes "$dast_name-zap" "$dast_name-app" >/dev/null 2>&1 || true
    docker network rm "$dast_name" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
  ((status == 0)) || echo "scan.sh: failed while $step. The details can hold secrets, so they" \
    "are hidden. To read them, run locally: SCAN_LOG=/tmp/scan.log scripts/scan.sh $scan" >&4
}

build_image() {
  step="building the image"
  docker build --tag "$APP_IMAGE" . >&2
}

trivy() {
  step="running Trivy"
  docker run --rm --volume ledgerline-trivy-cache:/root/.cache/trivy "$@"
}

require_target() {
  # Trivy exits 0 even when it could not parse the lockfile or the image.
  grep -q '"Target"' "$work/report" || die "Trivy found nothing it could scan"
}

readonly TRIVY_FLAGS=(--format json --no-progress --skip-version-check --disable-telemetry)

# Trivy masks the secret it matched, but quotes the lines around it and copies the image's
# settings in full. File names, paths and versions come from the image too, and can be secrets.
# So a finding is placed by layer number, and the report is built from checked fields only.
# shellcheck disable=SC2016 # These variables belong to jq.
readonly LOCATION='
  def matching($pattern): if type == "string" and test("\\A(" + $pattern + ")\\z") then . else error("unexpected value") end;
  def digest: matching("sha256:[0-9a-f]{64}");
  def location($layers):
    .Layer.DiffID as $id
    | ($layers | index($id | digest)) as $index
    | if $index then "image layer \($index + 1)" else error("unknown layer") end;
  def secret_location($layers): if .Layer == null then "image settings" else location($layers) end;'

# shellcheck disable=SC2016
readonly SAFE_IMAGE_REPORT="$LOCATION"'
  def level: matching("CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN");
  # A long run of mixed characters is more likely a key than a name.
  def package_name:
    if type != "string" then error("no package name")
    elif length <= 64 and test("\\A[A-Za-z0-9][A-Za-z0-9.+_-]*\\z")
      and all(scan("[A-Za-z0-9]+"); length <= 12 or test("\\A[a-z]+[0-9]{0,2}\\z"))
    then . else "unusual-name" end;
  def vulnerability($layers): {
    VulnerabilityID: .VulnerabilityID | matching("[A-Za-z0-9-]+"),
    PkgName: .PkgName | package_name,
    PkgPath: location($layers),
    InstalledVersion: "in the image",
    FixedVersion: (.FixedVersion | if . == null or type == "string" then . else error("bad version") end),
    Severity: .Severity | level
  };
  def secret: {
    RuleID: .RuleID | matching("[a-z0-9-]+"),
    Severity: .Severity | level,
    StartLine: (.StartLine | if type == "number" then . else error("no line") end)
  };
  [.Metadata.DiffIDs[] | digest] as $layers
  | if all(.Results[]; .Class == "secret") then error("no packages were scanned") else . end
  | {
      CreatedAt,
      Metadata: {ImageID: .Metadata.ImageID | digest, DiffIDs: $layers},
      Results: [
        .Results[]
        | if (.Class == "secret") != has("Secrets") then error("incomplete result")
          elif .Class == "secret" then
            if (.Secrets | length) == 0 or has("Vulnerabilities") then error("incomplete result") else . end
            | .Secrets[]
            | {Target: secret_location($layers), Class: "secret", Secrets: [secret]}
          else
            {Target: "image packages", Class: .Class | matching("os-pkgs|lang-pkgs")}
            + if has("Vulnerabilities")
              then {Vulnerabilities: [.Vulnerabilities[] | vulnerability($layers)]} else {} end
          end
      ]
    }'

# For the local log only: where each finding really is.
# shellcheck disable=SC2016
readonly IMAGE_FILES="$LOCATION"'
  .Metadata.DiffIDs as $layers
  | .Results[]
  | .Target as $target
  | (.Secrets[]? | "\(secret_location($layers)):\(.StartLine) \(.RuleID) \($target)"),
    (.Vulnerabilities[]?
      | "\(location($layers)) \(.VulnerabilityID) \(.PkgName) \(.InstalledVersion) \(.PkgPath // $target)")'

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
    "$TRIVY" fs --scanners vuln "${TRIVY_FLAGS[@]}" /src >"$work/report"
  require_target
}

# Trivy reads a saved archive: mounting the Docker socket would give it root on the host.
# Layer results stay in memory: a layer once cached as part of a base image, which Trivy does
# not search for secrets, would stay unsearched in every later scan.
scan_image() {
  command -v jq >/dev/null || die "image needs jq"
  build_image
  step="saving the image"
  docker save --output "$work/ledgerline-scan.tar" "$APP_IMAGE"
  trivy --volume "$work/ledgerline-scan.tar:/ledgerline-scan.tar:ro" \
    "$TRIVY" image --scanners vuln,secret --cache-backend memory "${TRIVY_FLAGS[@]}" \
    --input /ledgerline-scan.tar >"$work/raw"
  step="checking the Trivy report"
  jq "$SAFE_IMAGE_REPORT" "$work/raw" >"$work/report" || die "the Trivy report is incomplete or has unexpected values"
  jq --raw-output "$IMAGE_FILES" "$work/raw"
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
  step="starting the app"
  dast_name="ledgerline-dast-$$"
  # Internal: neither container can reach anything but the other.
  docker network create --internal "$dast_name" >/dev/null
  docker run --detach --name "$dast_name-app" --network "$dast_name" --network-alias portal \
    --env INVOICE_PORTAL_PAYMENT_SIGNING_KEY="$(openssl rand -hex 32)" \
    "$APP_IMAGE" >/dev/null
  wait_for_app
  step="running ZAP"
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

umask 077
# 3 takes the hidden output, 4 the messages that are safe to show.
exec 3>>"${SCAN_LOG:-/dev/null}" 4>&2
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p reports
# A failed scan must not leave an earlier report for the gate to trust.
rm -f "$report"
scan=$1
step="running the $scan scan"
work=$(mktemp -d "$PWD/reports/.scan.XXXXXX")
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Reports come back over stdout or docker cp, never a writable mount, so they belong to
# the calling user on Linux too, where container and host user IDs differ.
"scan_$scan" >&3 2>&3
[[ -s "$work/report" ]] || die "the scanner wrote no report"
mv "$work/report" "$report"
echo "scan.sh: wrote $report" >&2
