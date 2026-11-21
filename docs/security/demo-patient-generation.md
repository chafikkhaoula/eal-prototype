# Generate a patient ID in the synthetic demo

The Publish form asks the gateway for an unused, pre-enrolled synthetic patient
pseudonym. The gateway checks the issuing account (Admin or Clinician) and the
active Fabric actor registry digest before reserving the ID. The two Publish tabs
share the new pseudonym. Consent, Access and Audit refresh their enrolled patient
scope from the gateway, so the new ID appears for the demo accounts enrolled for
it. Creating an ID does not create a consent policy, grant access or send clinical
data to FHIR or IPFS.

The allocation is local to the demo gateway. IDs are pre-enrolled by the operator
in the pinned registry, and each allocation makes one ID available in the UI and
HTTP workflows. Existing signature, actor, organization and policy checks continue
to apply. Retries of an allocation use the same request ID, so a lost response
does not reserve an additional patient. Keep the allocation database on a
persistent volume across restarts.

## Prepare and enable the demo

Use a separate synthetic instance for this feature. It needs a separate Fabric
channel, application data volumes and API/UI endpoints from the frozen research
deployment. Run the preparation with the public `actors.json` for the six demo
accounts from `provision_identity.py --demo`:

```bash
python3 scripts/security/prepare_demo_patient_pool.py \
  --actors "$EAL_DEMO_IDENTITY/actors.json" \
  --output-dir "$EAL_DEMO_STAGING/patient-pool" \
  --count 24
```

The command creates `actors.json` and `actor_registry_policy.go` in a new
directory. It preserves the original registrar file, public keys, passwords and
existing patient scopes. It prints the SHA-256 of the new registry.

1. Copy the staged Go file into `services/fabric/chaincode/receipts-go` in the
   demo build checkout. Keep the demo package's gateway pin configured for its
   own gateway certificate. Run `go test -mod=vendor ./...` in that directory.
2. Install and commit that package on the **demo** channel. For an already
   deployed definition, approve the next sequence through
   [the Fabric lifecycle](https://hyperledger-fabric.readthedocs.io/en/release-2.5/chaincode_lifecycle.html).
   Query `GetActorRegistryDigest` as the gateway and compare it with the hash
   printed by the preparer.
3. In the **demo** API, mount the staged `actors.json` read-only at
   `EAL_ACTOR_REGISTRY_PATH`. Keep the matching `users.json` for these demo
   accounts. Build the API and UI from the same checkout, point the API at the demo
   Fabric definition, and set `EAL_DEMO_PATIENTS_ENABLED=true`. To change the
   persistent database location, set `EAL_DEMO_PATIENTS_DB` (default
   `/app/data/demo_patients.sqlite3`).
4. Sign in as `admin1` or `clinician1`, open **Publish**, and click
   **Generate ID**. Both publication forms should show the same new pseudonym.
   Publish a synthetic observation. In the other workspaces open the patient by
   that ID with an enrolled account. Access remains subject to the policy you
   sign in **Consent**.

When the pool is exhausted, prepare a new enrollment from the current demo's
registry, leaving already allocated IDs in it. Deploy the matching registry
and package together and retain the allocation database. Outside the opted-in
demo, the allocation endpoint is disabled and unallocated synthetic IDs do not
appear in patient scope responses.

## Start the isolated demo on WSL

The launcher uses the already prepared stage containing a clean checkout at
`ebad074`, the original public registry and the new `pool/` files. It uses
`~/fabric-samples/bin` by default and needs Docker Compose and Go 1.22 or newer.
For a different installation, supply `--fabric-samples`.

Run `scripts/security/launch_generate_id_demo.py` with `--stage` set to the
parent directory of `pool`, and `--registry-sha256` set to the value printed
by the preparer. It creates a private `isolated-demo/` directory there, builds
two new application images, and creates a single peer, single orderer Fabric
channel in the demo's own Compose project. It reuses the cached software
images from the local research setup and copies the six existing demo password
hashes into the new project's private identity directory. It does not read
plaintext passwords or copy the research ledger or clinical data.

After `DEMO=READY`, open [the demo Publish page](http://127.0.0.1:3100/publish)
and sign in using an existing demo account and password. As `admin1` or
`clinician1`, generate an ID and publish a synthetic observation. Check that the
same ID appears in Consent, Access and Audit for accounts enrolled for it. The
demo's Fabric, FHIR, IPFS and API data are separate from anything on port 3000.
Its one organization Fabric setup is for checking functionality.

The same launch command can be resumed after a restart. `STOP_DEMO` pauses
the separate project without removing its data.
