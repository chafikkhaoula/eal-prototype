"""Recorded-time compatibility replay in the new SQL-only image, not a benchmark."""
import json
import os
from pathlib import Path
import sys

try:
    from sqlite_baseline_v2 import runtime_facts
    from sql_reference_v2 import projection, strict_json, sha
    from seed_sql_http_v2 import seed
except ModuleNotFoundError:
    from scripts.experiments.sqlite_baseline_v2 import runtime_facts
    from scripts.experiments.sql_reference_v2 import projection, strict_json, sha
    from scripts.experiments.seed_sql_http_v2 import seed


def replay(payload):
    facts=runtime_facts(os.environ['EAL_SQLITE_LIBRARY_SHA256'])
    registry=Path(os.environ['EAL_ACTOR_REGISTRY_PATH']).read_bytes()
    initial=payload['seed'];rows=payload['accesses']
    if sha(registry)!=initial['registrySHA256'] or len(initial['receipts'])!=115 or len(rows)!=138:
        raise RuntimeError('REVIEWED_PILOT_HISTORY_REQUIRED')
    if initial['policy']['version']!=64 or initial['policy']['enabled'] is not True:
        raise RuntimeError('PRESERVED_PILOT_POLICY_REQUIRED')
    db=seed(Path(os.environ['EAL_SQL_DATABASE']),registry,os.environ['PROFILE_VERSION'],
        initial['receipts'],initial['patient'],initial['policy'])
    moment=[None];db.clock=lambda:moment[0]
    seen=set()
    for value in rows:
        envelope=value['envelope'];expected=value['receipt'];intent=strict_json(envelope['body'])
        if expected['id'] in seen:raise RuntimeError('UNIQUE_PILOT_REQUESTS_REQUIRED')
        moment[0]=expected['txTimestamp']
        result=db.submit(envelope,intent['actorId'],'ACCESS_EVALUATE')
        if projection(result)!=projection(expected):raise RuntimeError('NEW_SQLITE_SEMANTIC_DIFFERENCE')
        seen.add(expected['id'])
    exported=db.export()
    if len(exported['receipts'])!=253 or exported['consumedNonces']!=252 or len(exported['policyHistory'])!=64:
        raise RuntimeError('NEW_SQLITE_HISTORY_OR_NONCE_DIFFERENCE')
    db.backup(Path(os.environ['EAL_SQL_DATABASE']).parent/'compatibility-snapshot.sqlite')
    report={'schema':'EAL_SQLITE_BASELINE_COMPATIBILITY_V1','result':'PASS','runtime':facts,
        'sourcePilotSHA256':payload['pilotSHA256'],'clock':'Recorded pilot timestamps; no elapsed time measured',
        'seedReceiptProjections':115,'replayedAccessProjections':138,'sqlRecords':253,'sqlNonces':252,'sqlPolicyVersions':64,
        'newFabricTransactions':0,'newHTTPBusinessPosts':0,'performanceSamples':0,'sourceDatasetUnchanged':True}
    path=Path(os.environ['EAL_SQL_DATABASE']).parent/'COMPATIBILITY.json'
    with path.open('x') as stream:json.dump(report,stream,indent=2);stream.flush();os.fsync(stream.fileno())
    print(json.dumps(report))


if __name__=='__main__':replay(strict_json(sys.stdin.buffer.read()))
