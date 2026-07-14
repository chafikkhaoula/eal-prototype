#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(
  cd "$(dirname "${BASH_SOURCE[0]}")/../.."
  pwd
)"

HAPI_BASE_URL="${HAPI_BASE_URL:-http://localhost:8080/fhir}"
PROFILE_FILE="${PROFILE_FILE:-$ROOT_DIR/docs/ig-lite/eal-transaction-bundle-profile.json}"
RESULTS_DIR="${RESULTS_DIR:-$ROOT_DIR/results/profile-bootstrap}"

PROFILE_ID="eal-transaction-bundle"
PROFILE_CANONICAL_URL="https://eal.local/fhir/StructureDefinition/eal-transaction-bundle"

mkdir -p "$RESULTS_DIR"

if [[ ! -f "$PROFILE_FILE" ]]; then
  echo "PROFILE_FILE_NOT_FOUND=$PROFILE_FILE"
  exit 1
fi

python3 -m json.tool "$PROFILE_FILE" > /dev/null

echo "PROFILE_FILE=$PROFILE_FILE"
echo "HAPI_BASE_URL=$HAPI_BASE_URL"
echo "Waiting for HAPI FHIR..."

HAPI_READY=false

for attempt in $(seq 1 60); do
  if curl -fsS \
    "$HAPI_BASE_URL/metadata" \
    > /dev/null
  then
    HAPI_READY=true
    break
  fi

  sleep 2
done

if [[ "$HAPI_READY" != "true" ]]; then
  echo "HAPI_READY=false"
  exit 1
fi

echo "HAPI_READY=true"

curl -fsS -X POST \
  "$HAPI_BASE_URL/StructureDefinition/\$validate" \
  -H 'Accept: application/fhir+json' \
  -H 'Content-Type: application/fhir+json' \
  --data-binary "@$PROFILE_FILE" \
  > "$RESULTS_DIR/profile-validation.json"

python3 - "$RESULTS_DIR/profile-validation.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
outcome = json.loads(path.read_text())

blocking = [
    issue
    for issue in outcome.get("issue", [])
    if issue.get("severity") in {"error", "fatal"}
]

warnings = [
    issue
    for issue in outcome.get("issue", [])
    if issue.get("severity") == "warning"
]

print(f"PROFILE_VALIDATION_WARNING_COUNT={len(warnings)}")
print(f"PROFILE_VALIDATION_BLOCKING_COUNT={len(blocking)}")

if blocking:
    print(json.dumps(blocking, indent=2))
    raise SystemExit("PROFILE_VALIDATION_FAILED")

print("PROFILE_VALIDATION_PASS=true")
PY

HTTP_STATUS="$(
  curl -sS \
    -o "$RESULTS_DIR/profile-install.json" \
    -w '%{http_code}' \
    -X PUT \
    "$HAPI_BASE_URL/StructureDefinition/$PROFILE_ID" \
    -H 'Accept: application/fhir+json' \
    -H 'Content-Type: application/fhir+json' \
    --data-binary "@$PROFILE_FILE"
)"

echo "PROFILE_INSTALL_HTTP=$HTTP_STATUS"

case "$HTTP_STATUS" in
  200|201)
    ;;
  *)
    cat "$RESULTS_DIR/profile-install.json"
    exit 1
    ;;
esac

ENCODED_PROFILE_URL="$(
  python3 - "$PROFILE_CANONICAL_URL" <<'PY'
import sys
import urllib.parse

print(
    urllib.parse.quote(
        sys.argv[1],
        safe="",
    )
)
PY
)"

curl -fsS \
  "$HAPI_BASE_URL/StructureDefinition?url=$ENCODED_PROFILE_URL" \
  -H 'Accept: application/fhir+json' \
  > "$RESULTS_DIR/profile-search.json"

python3 - \
  "$RESULTS_DIR/profile-search.json" \
  "$PROFILE_ID" \
  "$PROFILE_CANONICAL_URL" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
expected_id = sys.argv[2]
expected_url = sys.argv[3]

bundle = json.loads(path.read_text())
entries = bundle.get("entry", [])

matches = []

for entry in entries:
    resource = entry.get("resource", {})

    if (
        resource.get("resourceType")
        == "StructureDefinition"
        and resource.get("id") == expected_id
        and resource.get("url") == expected_url
    ):
        matches.append(resource)

print(f"PROFILE_SEARCH_TOTAL={bundle.get('total', 0)}")
print(f"PROFILE_EXACT_MATCH_COUNT={len(matches)}")

if len(matches) != 1:
    raise SystemExit(
        "PROFILE_REGISTRATION_NOT_VERIFIED"
    )

profile = matches[0]

print(f"PROFILE_VERSION={profile.get('version')}")
print(f"PROFILE_STATUS={profile.get('status')}")
print("PROFILE_BOOTSTRAP_PASS=true")
PY
