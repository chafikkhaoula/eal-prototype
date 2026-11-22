# EAL clinical demonstration

Use this revision on the existing synthetic demo at `http://127.0.0.1:3100`. The
research stack at port 3000 and its benchmark data are a separate deployment.

From a clean worktree at the reviewed revision:

```bash
python3 "$EAL_SOURCE/scripts/security/install_presentation_demo.py" \
  --stage "$EAL_DEMO" --source "$EAL_SOURCE" \
  --revision "$(git -C "$EAL_SOURCE" rev-parse HEAD)" \
  --enrollment "$HOME/eal-v2-client-keys-20261110T204913Z" --apply
```

The installer builds the API and UI before switching them, keeps the demo's
existing named volumes and Fabric channel, and closes the demo's direct IPFS
gateway port. Authorized downloads use the existing access receipt, same
signing account, and current sharing rule. No new Fabric definition is
installed. The installer prints the exact command to restore the demo's old
images and host port mapping. Omit `--apply` for an inspection of the original
Compose plan; `--enrollment` is optional.

Before screen sharing, set up the browser once for accounts that save rules or
request records. The installer can prepare encrypted setup links in
`isolated-demo/browser-setup/`, one private text file per account. In WSL,
`clip.exe < "$EAL_DEMO/isolated-demo/browser-setup/consent1.txt"` copies the
link to the Windows clipboard without printing it. Paste it into the browser
address bar, sign in as that account and choose **Remember this device**
only on the demo computer. If this account's password was changed after
enrollment, the setup form also accepts the original signing password once;
it then protects the saved key with the current login password. Subsequent
logins use the normal login page. Use the same browser profile and the same
origin, `127.0.0.1:3100`. Setup is unnecessary for publish-only and audit-only
accounts. Keep private enrollment material out of slides and screen sharing.

If the operator has the original enrollment folder and the demo passwords
have been rotated, `scripts/security/copy_demo_browser_setup.py` can instead
copy a setup link protected with the current password. Run it in WSL with
Python and `cryptography` installed:

```bash
python3 -B scripts/security/copy_demo_browser_setup.py \
  --stage "$EAL_DEMO" --enrollment "$HOME/eal-v2-client-keys-20261110T204913Z" \
  --account admin1
```

After `LIEN_COPIE`, paste into Chrome's address bar, enter the current login
password, check **Remember this device**, and leave the old-password field
blank. The helper checks the installed demo identity and uses the existing
key. It does not start or replace any service.

Rehearse the scenario with synthetic data:

| Page | Demo action |
| --- | --- |
| Publish | Add or select a synthetic patient. Publish a sample PDF and wait for **Record published**. |
| Consent | Select the same patient. Allow the requester's institution to share **Medical document** for **Treatment**. Save the rule. |
| Access | Select that patient and document. Ask for **Treatment**, then download the approved document. To show a refusal, request the same document for a different purpose. |
| Audit | View this patient's activity. Show the publication, saved rule, and both access decisions. |

Use `clinician1`, `consent1`, `requester1`, and `auditor1` to show role
separation, or the existing `admin1` demo account for a shorter walkthrough.
When using the admin account for all actions, use the institution shown on
the Access page when setting the allowed institution in Consent.
