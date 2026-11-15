"""Build a fresh SQL history from committed receipt exports, outside timing.

Ordering is a declared policy-version topological replay, not a reconstruction
of Fabric block order. Every seeded projection must equal its committed source.
The service never starts from a partially initialized database.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

try:
    from sql_reference_v2 import SQLReference, projection, sha, strict_json
except ModuleNotFoundError:
    from scripts.experiments.sql_reference_v2 import SQLReference, projection, sha, strict_json


def require(value, code):
    if not value: raise ValueError(code)


def seed(database_path, registry, profile, receipts, patient, expected_policy):
    require(isinstance(receipts, list) and receipts and len(receipts) == len({r['id'] for r in receipts}), 'UNIQUE_COMMITTED_SOURCE_REQUIRED')
    require(all(r['patientPseudoId'] == patient and r['profileVersion'] == profile for r in receipts), 'SEED_SCOPE_DIFFERS')
    publications = sorted((r for r in receipts if r.get('docType') == 'PublishReceipt'), key=lambda r: r['id'])
    mutations = sorted((r for r in receipts if r.get('docType') == 'ConsentReceipt'), key=lambda r: int(r['policyVersion']))
    accesses = [r for r in receipts if r.get('docType') == 'AccessReceipt']
    require(len(publications) == 1 and len(publications) + len(mutations) + len(accesses) == len(receipts), 'REVIEWED_RECEIPT_TYPES_REQUIRED')
    require([int(r['policyVersion']) for r in mutations] == list(range(1, expected_policy['version'] + 1)), 'COMPLETE_POLICY_HISTORY_REQUIRED')
    require(json.loads(mutations[-1]['policySnapshotJSON']) == expected_policy, 'LATEST_POLICY_DIFFERS')
    require(all(1 <= int(r['policyVersion']) <= len(mutations) for r in accesses), 'ACCESS_POLICY_VERSION_OUTSIDE_HISTORY')
    moment = [None]
    db = SQLReference.create(database_path, registry, profile, lambda: moment[0])
    for row in publications: db.seed_publication(row)
    ordered = []
    for mutation in mutations:
        ordered.append(mutation)
        ordered.extend(sorted((r for r in accesses if r['policyVersion'] == mutation['policyVersion']), key=lambda r: r['id']))
    for row in ordered:
        moment[0] = row['txTimestamp']
        body = strict_json(row['signedRequestJSON'])
        result = db.submit({'body': row['signedRequestJSON'], 'signature': row['actorSignature']}, row['actorId'], body['operation'])
        require(projection(result) == projection(row), 'SEEDED_RECEIPT_PROJECTION_DIFFERS:' + row['id'])
    exported = db.export()
    require(len(exported['receipts']) == len(receipts) and exported['currentPolicies'] == [expected_policy], 'SEEDED_FINAL_STATE_DIFFERS')
    return db


def main():
    value = strict_json(sys.stdin.buffer.read())
    path = Path(os.environ['EAL_SQL_DATABASE'])
    require(not path.exists() and not (path.parent / 'seed-metadata.json').exists(), 'EXISTING_SEED_REQUIRES_REVIEW_NO_RESET')
    raw = Path(os.environ['EAL_ACTOR_REGISTRY_PATH']).read_bytes()
    require(sha(raw) == value['registrySHA256'], 'SEED_REGISTRY_DIFFERS')
    db = seed(path, raw, os.environ['PROFILE_VERSION'], value['receipts'], value['patient'], value['policy'])
    metadata = {'schema': 'EAL_SQL_HTTP_SEED_V1', 'seedInputSHA256': sha(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()),
        'registrySHA256': sha(raw), 'profileVersion': db.profile, 'sourceReceipts': len(value['receipts']),
        'policyVersion': value['policy']['version'], 'publicationSeededOnly': True,
        'clock': 'Recorded timestamps only during untimed initialization; live UTC during HTTP requests',
        'ordering': 'Policy-version topological replay; not Fabric block-order reconstruction',
        'createdAt': datetime.now(timezone.utc).isoformat()}
    with (path.parent / 'seed-metadata.json').open('x') as stream:
        json.dump(metadata, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    print(json.dumps(metadata))


if __name__ == '__main__': main()
