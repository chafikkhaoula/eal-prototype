#!/usr/bin/env bash
set -euo pipefail

D="${1:?Usage: verify_post_recovery_contract.sh EVIDENCE_DIR}"

for file in \
  02-publish-request.json \
  03-publish-response.json \
  11-audit-response.json
do
  test -f "$D/$file"
done

P="$(
  jq -er \
    '.patientPseudoId
     | select(type=="string" and length>0)' \
    "$D/02-publish-request.json"
)"

C="$(
  jq -er \
    '.bundleCID
     | select(type=="string" and length>0)' \
    "$D/03-publish-response.json"
)"

R="$(
  jq -er '.receipt.id' \
    "$D/03-publish-response.json"
)"

jq -e \
  --arg patient "$P" \
  --arg cid "$C" \
  --arg receipt "$R" \
  '
  (.receipt.patientPseudoId==$patient) and
  (.receipt.id==$receipt) and
  (.receipt.eventType=="PUBLISH") and
  (.receipt.bundleCID==$cid) and
  (.receipt.validationPassed==true)
  ' \
  "$D/03-publish-response.json" \
  >/dev/null

jq -e \
  --arg patient "$P" \
  --arg cid "$C" \
  --arg receipt "$R" \
  '
  (.patientPseudoId==$patient) and
  (.count==4) and
  ((.timeline|length)==4) and
  ((.receipts|length)==4) and
  ([.timeline[].eventType]==[
    "PUBLISH",
    "CONSENT_CREATE",
    "ACCESS_GRANTED",
    "ACCESS_DENIED"
  ]) and
  ([.timeline[].id]==[.receipts[].id]) and
  (.timeline[0].id==$receipt) and
  (.receipts[0].id==$receipt) and
  ([
    .timeline[0].cid,
    .timeline[0].traceability.bundleCID,
    .timeline[0].details.bundleCID,
    .timeline[0].rawReceipt.bundleCID,
    .receipts[0].bundleCID
  ] | all(.==$cid))
  ' \
  "$D/11-audit-response.json" \
  >/dev/null

echo "PATIENT_PSEUDO_ID=$P"
echo "BUNDLE_CID=$C"
echo "PUBLISH_RECEIPT_ID=$R"
echo "AUDIT_EVENT_COUNT=4"
echo "AUDIT_CID_CONTRACT=PASS"
echo "POST_RECOVERY_CONTRACT_VERIFICATION=PASS"
