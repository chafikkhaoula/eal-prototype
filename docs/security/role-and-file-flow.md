# Role and file flow for the EAL demo

The operator enrolls the account, verified institution, role and patient scope. EAL sends each role to its existing workspace on sign-in: Clinician to Publish, Consent Manager to Consent, Requester to Access, Auditor to Audit. The account does not choose a role or requesting institution.

## Activate a device

For an already enrolled account, the operator can create an activation link from its individual encrypted key package:

```bash
python3 scripts/security/create_activation_link.py \
  --origin http://127.0.0.1:3100 \
  --key /path/to/actor.eal-key.json \
  --output /private/path/to/actor.activation-url.txt
```

Give that account its individual link through the enrollment channel. The encrypted package travels in the URL fragment and is read in the browser; it is never in the login request or the ledger. The browser checks the package against the enrolled public key after successful sign-in. If the account password was already rotated, the original signing password is needed during this activation only.

On a trusted personal device, selecting **Remember this device** rewraps the validated key locally under the current sign-in password. Future sign-ins unlock it locally. The browser stores the encrypted package; the usable key stays in tab memory and clears on logout. **Forget this device** removes the saved package. A shared workstation should leave the option unchecked. This is paired client signing using the existing EAL protocol, not a service to create, verify, revoke or rotate identities automatically. New actors still require administrator enrollment and corresponding Fabric registry deployment.

## Publish, share and request

1. Publish a measurement or file and wait for it to be committed. When the account can manage consent, follow **Set sharing for this patient**.
2. The Consent Manager chooses the enrolled institutions, record types, purpose and optional dates. This rule applies to the patient and selected record types. A new patient loads a fresh form.
3. The Requester chooses a published record in Access. EAL supplies the institution from the signed-in account and binds the signed request to the chosen publication receipt and exact part (original file or FHIR data). Consent is therefore still a patient-level rule; the decision and its evidence are file-specific.
4. Audit records the request and its decision, reason and consent version. Saving a rule alone does not release any file. A missing rule is a prerequisite, not an ambiguous committed access decision.

## Optional controlled file delivery

Set `EAL_CONTROLLED_CONTENT_ENABLED=true` only for a deployment whose IPFS RPC, IPFS gateway and FHIR origin are private to the app. For the isolated Compose demo remove the published IPFS gateway port (8181), keep Kubo offline, and do not publish the FHIR service. This switch does not itself change Docker network exposure.

With delivery enabled, **Download approved record** calls the authenticated Access endpoint. It takes a server-issued access receipt reference, never a client-supplied CID or file path. The API checks the exact actor, scope, signed publication and selected part, the GRANTED receipt, its still-current consent snapshot and the signed request lifetime. It rechecks the policy before release and returns an attachment without browser-cache permission. Raw CID view/verify routes are disabled in this mode; Audit can still verify a publication receipt in scope.

With delivery disabled, the old demo can still show the access decision. Content bytes that were already delivered cannot be recalled. This is for synthetic demo data; deployment with real clinical data also requires institutional identity, transport/storage protections and control of direct off-chain access.
