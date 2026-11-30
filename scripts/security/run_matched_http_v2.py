#!/usr/bin/env python3
"""Bounded pilot of the activated EAL API against isolated SQLite WAL/FULL.

Exactly 90 measured + 48 warmup access requests per backend, paired by signed
envelope. Two additional Fabric consent mutations bracket the campaign. The
existing API/UI, chaincode and prior evidence are never replaced or reset.
Interrupted measurement intents cannot be resumed or retried automatically.
"""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from scripts.security import accept_signed_workflows_v2 as acceptance
from scripts.security import resume_signed_capture_v2 as capture
from scripts.experiments import matched_http_v2 as http
from scripts.experiments.compare_sql_reference_v2 import aliases
from scripts.experiments.sql_reference_v2 import CORE_FIELDS, projection

activation, preparation = acceptance.activation, acceptance.preparation
require, digest, read_json = acceptance.require, acceptance.digest, acceptance.read_json
BASES = {'fabric': 'http://127.0.0.1:8000', 'sql': 'http://127.0.0.1:18001'}
NATIVE_FILES = ('app/main.py', 'app/core/auth.py', 'app/core/config.py', 'app/routers/auth.py',
                'app/routers/consent.py', 'app/services/signed_requests.py')
TOOLS = ('sql_reference_v2.py', 'sql_http_reference_v2.py', 'seed_sql_http_v2.py', 'Dockerfile.sql-http-v2')
SCHEMA = 'EAL_MATCHED_HTTP_PILOT_V1'


def verified_base_tag(engine, report):
    # Activated containers use an image ID in Config.Image. Dockerfile FROM
    # needs the reviewed local tag, independently resolved back to that ID.
    image = report['images']['api']; tag = image['tag']
    require(isinstance(tag,str) and tag.startswith('eal-api:v2-')
        and engine.image(tag)['Id'] == image['id'], 'API_BASE_TAG_NO_LONGER_PINNED')
    return tag

# Hex avoids peer CLI's pretty-printing of raw JSON string fields. Export only
# this patient's receipts, without the UI's quadratic related-event expansion.
TIMELINE = r'''
import json,re,subprocess,sys
from app.clients.fabric import fabric_client
from app.core.config import settings
patient=json.load(sys.stdin)['patient']
result=subprocess.run(['peer','chaincode','query','-C',settings.FABRIC_CHANNEL,'-n',settings.FABRIC_CHAINCODE,
    '-c',json.dumps({'Args':['GetPatientTimeline',patient]}),'--hex'],env=fabric_client._peer_env(),capture_output=True,timeout=90)
if result.returncode:raise RuntimeError('READ_ONLY_TIMELINE_QUERY_FAILED')
if re.fullmatch(rb'(?:[0-9a-f]{2})+\n?',result.stdout) is None:raise RuntimeError('HEX_TIMELINE_REQUIRED')
print(bytes.fromhex(result.stdout.decode().strip()).decode())
'''


def sidecar_configuration(api, image, name, volume, seed_sha, sources):
    env = dict(v.split('=', 1) for v in api['Config']['Env'] if '=' in v)
    require(len(env.get('EAL_AUTH_SECRET', '').encode()) >= 32, 'ACTIVATED_AUTH_SECRET_REQUIRED')
    identity = [m for m in api['Mounts'] if m['Destination'] == '/app/data/identity']
    require(len(identity) == 1 and identity[0]['Type'] == 'volume' and identity[0]['RW'] is False, 'EXISTING_READ_ONLY_IDENTITY_VOLUME_REQUIRED')
    values = {k: env[k] for k in ('EAL_AUTH_SECRET', 'EAL_AUTH_USERS_PATH', 'EAL_ACTOR_REGISTRY_PATH', 'PROFILE_VERSION')}
    require(values['EAL_AUTH_USERS_PATH'] == '/app/data/identity/users.json'
        and values['EAL_ACTOR_REGISTRY_PATH'] == '/app/data/identity/actors.json', 'REVIEWED_IDENTITY_PATHS_REQUIRED')
    values.update(EAL_SQL_SEED_SHA256=seed_sha, EAL_SQL_NATIVE_SOURCE_SHA256=http.canonical(sources).decode())
    limits = ('Memory', 'MemorySwap', 'MemoryReservation', 'NanoCpus', 'CpuQuota', 'CpuPeriod', 'CpuShares', 'CpusetCpus', 'CpusetMems', 'PidsLimit')
    host = {k: api['HostConfig'][k] for k in limits if api['HostConfig'].get(k) is not None}
    host.update(RestartPolicy={'Name': 'no'}, PortBindings={'8000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '18001'}]},
        Mounts=[{'Type': 'volume', 'Source': volume, 'Target': '/sql-data', 'ReadOnly': False},
                {'Type': 'volume', 'Source': identity[0]['Name'], 'Target': '/app/data/identity', 'ReadOnly': True}])
    return {'Image': image, 'Env': [k+'='+v for k,v in values.items()], 'ExposedPorts': {'8000/tcp': {}},
        'Labels': {'eal.research.owner': name, 'eal.research.schema': SCHEMA}, 'HostConfig': host}


class Pilot(acceptance.Acceptance):
    def __init__(self, report, report_sha):
        self.activation_path, self.activation_sha = report, report_sha
        self.activation, self.prepared, self.preparation_dir, self.signer = acceptance.read_context(report, report_sha)
        self.client_private = self.preparation_dir.parent
        name = 'matched-http-pilot-v2-' + report_sha[:12]
        self.private = self.client_private / name
        self.public = Path.home() / 'eal-experiment-runs' / name
        self.private.mkdir(mode=0o700, exist_ok=True)
        self.public.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.private / 'journal.json'
        self.execution = acceptance.utcnow().strftime('%Y%m%dT%H%M%S%fZ')
        self.calls = activation.Calls(self.private / 'logs')
        pins = {'runnerSHA256': digest(Path(__file__).read_bytes()),
            'helpers': {Path(m.__file__).name:digest(Path(m.__file__).read_bytes()) for m in (acceptance,capture,activation,preparation,http)},
            'sqlTools': {name:digest((ROOT/'scripts/experiments'/name).read_bytes()) for name in TOOLS}}
        self.state = read_json(self.path) if self.path.exists() else {'schema': SCHEMA, 'activationSHA256': report_sha,
            'lastBlock': 0, 'name': name, 'started': False, 'batches': [], 'mutations': {}, 'complete': False, 'sourcePins': pins}
        require(self.state.get('schema') == SCHEMA and self.state.get('activationSHA256') == report_sha
            and self.state.get('sourcePins') == pins, 'PRESERVED_CAMPAIGN_OR_SOURCE_MISMATCH')
        self.tokens, self.keys, self.secrets = {}, {}, []
        self.transport = acceptance.Transport()
        self.identity = Path(self.prepared['enrollment']['identityDirectory'])
        actors_raw = (self.identity / 'actors.json').read_bytes()
        require(digest(actors_raw) == self.activation['registrySHA256'], 'ENROLLED_REGISTRY_CHANGED')
        registry = json.loads(actors_raw)
        self.actors = {r['actorId']: r for r in registry['actors']}; self.roles = aliases(registry)
        patients = self.prepared['enrollment']['patients']
        require(len(patients) == 1 and len(self.actors) == 6 and all(patients[0] in a['patients'] for a in self.actors.values()), 'ONE_ENROLLED_SYNTHETIC_PATIENT_REQUIRED')
        self.patient, self.profile = patients[0], self.prepared['deployment']['settings']['PROFILE_VERSION']
        self.context = {k: self.prepared['deployment'][k] for k in ('gatewayMSP', 'gatewayCertificateSHA256')}
        self.context['registrySHA256'] = digest(actors_raw)
        self.sql_name, self.volume = 'eal-sql-http-pilot-' + report_sha[:12], 'eal_sql_http_pilot_' + report_sha[:12]
        self.rows = []
        self.public_file('activation-report.json', report.read_bytes())
        self.public_file('actors.json', actors_raw)
        self.public_file('SOURCE-PINS.json', acceptance.json_bytes(pins))

    def save(self): activation.atomic_json(self.path, self.state)

    def raw_get(self, route, role, backend='fabric'):
        response = http.request(BASES[backend], 'GET', route, token=self.tokens[self.roles[role]])
        require(response['httpStatus'] == 200 and response['jsonObject'], 'READ_ONLY_HTTP_UNAVAILABLE:' + backend)
        return response['body']

    def timeline(self, label):
        raw = self.calls.run('timeline-' + label, ['docker','exec','-i','-e','PYTHONPATH=/app','eal-api','python','-c',TIMELINE], {'patient': self.patient}, timeout=100)
        rows = json.loads(raw)
        require(isinstance(rows, list) and len(rows) == len({r['id'] for r in rows}), 'UNIQUE_PATIENT_EXPORT_REQUIRED')
        self.public_file('fabric-timeline-' + label + '.json', acceptance.json_bytes(rows))
        return rows

    def preflight(self):
        require(not self.state['started'], 'PRESERVED_PILOT_NO_AUTOMATIC_RESTART_USE_STATUS')
        active = subprocess.run(['pgrep','-af',r'node.*run-ui-workflow-collection[.]mjs|python.*run_(signed_races[^ ]*|race|history|content)[.]py'], capture_output=True, text=True)
        require(active.returncode == 1 and not active.stdout, 'ANOTHER_EXPERIMENT_MUST_FINISH_FIRST')
        endpoint = os.environ.get('DOCKER_HOST') or json.loads(self.calls.run('docker-context', ['docker','context','inspect','--format','{{json .Endpoints.docker.Host}}']))
        self.engine = activation.Engine(endpoint)
        facts = capture.validate_live(self, self.engine)
        require(len(set(facts['heights'].values())) == 1 and abs((acceptance.utcnow() - datetime.fromisoformat(facts['capturedAt'])).total_seconds()) < 5,
                'PEER_HEIGHTS_OR_GATEWAY_CLOCK_DIFFER')
        api = self.engine.inspect('eal-api')
        require(self.engine.inspect(self.sql_name, missing=True) is None, 'EXISTING_SQL_CONTAINER_REQUIRES_REVIEW')
        require(self.engine.call('GET','/volumes/' + self.volume, missing=True) is None, 'EXISTING_SQL_VOLUME_REQUIRES_REVIEW')
        self.login()
        policy = self.raw_get('/consent/active/' + self.patient, 'ConsentManager')['policy']
        require(isinstance(policy, dict) and policy['enabled'] is False and policy['version'] >= 63, 'PREVIOUS_REVOKED_POLICY_REQUIRED')
        self.source_receipts = self.timeline('before-setup')
        publications = [r for r in self.source_receipts if r.get('docType') == 'PublishReceipt']
        require(len(publications) == 1 and publications[0].get('resourceType') == 'Observation' and publications[0].get('bundleCID'), 'EXISTING_OBSERVATION_PUBLICATION_REQUIRED')
        self.publication = publications[0]
        latest = max((r for r in self.source_receipts if r.get('docType') == 'ConsentReceipt'), key=lambda r: int(r['policyVersion']))
        require(json.loads(latest['policySnapshotJSON']) == policy, 'POLICY_AND_COMMITTED_HISTORY_DIFFER')
        self.state.update(previousPolicyReceipt=latest, originalAPI=api['Id'], originalUI=self.engine.inspect('eal-ui')['Id'])
        self.api = api
        files = {r['path']: r['sha256'] for r in self.prepared['source']['files']}
        self.native_sources = {name: files['services/api/' + name] for name in NATIVE_FILES}
        for name, expected in self.native_sources.items():
            require(digest((self.preparation_dir / 'source/services/api' / name).read_bytes()) == expected, 'FROZEN_HTTP_SOURCE_CHANGED')
        self.tools = {name: digest((ROOT / 'scripts/experiments' / name).read_bytes()) for name in TOOLS}
        self.public_file('PLAN.json', acceptance.json_bytes({'schema': SCHEMA, 'clients': [1,5,10], 'iterations': 10, 'repeats': 1,
            'outcomes': http.OUTCOMES, 'measuredPerBackend': 90, 'warmupsPerBackend': 48, 'additionalFabricConsentMutations': 2,
            'newPublications': 0, 'boundary': 'Fresh HTTP/1.1 connection to parsed response, durable receipt required; signing/login/semantic validation excluded',
            'pairing': 'Same envelope bytes, sequential backend microbatches with alternating first backend; no automatic retries',
            'classification': 'PILOT_ONLY; no inferential performance conclusion', 'tools': self.tools, 'nativeSourceFiles': self.native_sources}))
        self.public_file('ENVIRONMENT.json', acceptance.json_bytes({'preflight': facts, 'python': platform.python_version(),
            'platform': platform.platform(), 'deployedSourceCommit': self.prepared['source']['commit'],
            'images': self.activation['images'], 'apiLimits': {k: api['HostConfig'].get(k) for k in ('Memory','MemorySwap','NanoCpus','CpuQuota','CpuPeriod','CpusetCpus')},
            'apiCommand': api['Config']['Cmd'], 'hardware': {name: Path('/proc/' + name).read_text() for name in ('meminfo','version')},
            'cpuCount': os.cpu_count(), 'limitations': ['One WSL/Docker host; SQL is centrally administered SQLite WAL/FULL',
                'Existing Fabric peers/orderers remain running during both arms; no equal-cost topology claim',
                'Request ACK latency excludes async downstream work and clinical content retrieval',
                'Performance capture uses API receipts and timeline export; full native block audit is separate']}))
        base_tag = verified_base_tag(self.engine, self.activation)
        tag = 'eal-sql-http:pilot-' + self.activation_sha[:12]
        self.calls.run('build-isolated-sql-http', ['docker','build','--pull=false','--network=none','--build-arg','EAL_API_BASE='+base_tag,
            '-f',str(ROOT/'scripts/experiments/Dockerfile.sql-http-v2'),'-t',tag,str(ROOT/'scripts/experiments')], timeout=240)
        self.state['sqlImage'] = self.engine.image(tag)['Id']
        self.event({'stage': 'preflight', 'policyVersion': policy['version'], 'receipts': len(self.source_receipts)})
        self.state['started'] = True; self.save()
        print('PREFLIGHT=PASS|CHAINCODE=1.11|PEERS=7|PILOT_ONLY', flush=True)

    def mutate(self, slot, operation, parameters, expect):
        actor = self.roles['ConsentManager']
        payload = self.signer.sign(self.keys[actor], actor, operation, self.patient, parameters, self.profile)
        case = {'payload': payload, 'signer': 'ConsentManager', 'expect': expect}
        require(slot not in self.state['mutations'], 'PRESERVED_MUTATION_MUST_NOT_BE_RETRIED')
        self.state['mutations'][slot] = case; self.save(); self.event({'stage': 'mutation-intent', 'slot': slot, 'case': case})
        response = http.request(BASES['fabric'], 'POST', '/consent' if operation == 'CONSENT_UPSERT' else '/consent/revoke', payload, self.tokens[actor])
        case['response'] = response; self.save(); self.event({'stage': 'mutation-response', 'slot': slot, 'response': response})
        require(response['httpStatus'] == 200 and response['jsonObject'] and response['body'].get('status') == 'committed', 'MUTATION_OUTCOME_REQUIRES_READ_ONLY_REVIEW')
        receipt = response['body']['receipt']
        acceptance.validate_receipt(receipt, case, self.actors[actor], self.context)
        case['receipt'] = receipt; self.save(); return receipt

    def setup(self):
        previous = self.state['previousPolicyReceipt']; old = json.loads(previous['policySnapshotJSON'])
        parameters = {'allowedOrgs': [self.actors[self.roles['RequesterA']]['organization']], 'resourceTypes': ['Observation'],
            'purpose': 'treatment', 'enabled': True, 'validFrom': (acceptance.utcnow()-timedelta(hours=1)).isoformat(),
            'validUntil': (acceptance.utcnow()+timedelta(days=7)).isoformat(), 'expectedVersion': old['version']}
        setup = self.mutate('setup', 'CONSENT_UPSERT', parameters, {'version': old['version']+1, 'decision': 'UPDATED', 'event': 'CONSENT_UPDATE',
            'previousHash': previous['policyHash'], 'previousSnapshot': previous['policySnapshotJSON']})
        self.policy, self.policy_hash = json.loads(setup['policySnapshotJSON']), setup['policyHash']
        rows = self.timeline('seed')
        require({r['id']:r for r in rows} == {r['id']:r for r in self.source_receipts + [setup]}, 'UNJOURNALED_SETUP_HISTORY_REQUIRES_REVIEW')
        seed = {'registrySHA256': self.activation['registrySHA256'], 'patient': self.patient, 'policy': self.policy, 'receipts': rows}
        self.public_file('SQL-SEED.json', http.canonical(seed))
        seed_sha = digest(http.canonical(seed)); image = self.state['sqlImage']
        self.engine.call('POST','/volumes/create', {'Name': self.volume, 'Labels': {'eal.research.owner': self.state['name']}})
        config = sidecar_configuration(self.api, image, self.state['name'], self.volume, seed_sha, self.native_sources)
        # A separate network-disabled helper initializes only the new volume.
        helper = json.loads(json.dumps(config)); helper['Cmd'] = ['sleep','600']
        helper['HostConfig'].pop('PortBindings'); helper['HostConfig']['NetworkMode'] = 'none'
        helper_name = self.sql_name + '-seed'
        value = self.engine.call('POST','/containers/create?name='+helper_name, helper)
        self.state['seedHelper'] = value['Id']; self.save()
        self.engine.call('POST','/containers/'+value['Id']+'/start')
        try:
            metadata = json.loads(self.calls.run('initialize-isolated-sql-history', ['docker','exec','-i',helper_name,'python','/opt/eal-sql/seed_sql_http_v2.py'], seed, timeout=300))
        finally: self.engine.call('POST','/containers/'+value['Id']+'/stop?t=5')
        require(metadata['seedInputSHA256'] == seed_sha, 'SEED_DIGEST_DIFFERS')
        value = self.engine.call('POST','/containers/create?name='+self.sql_name, config)
        self.state['sqlContainer'] = value['Id']; self.state['sqlImage'] = image; self.save()
        self.engine.call('POST','/containers/'+value['Id']+'/start')
        for _ in range(60):
            health = http.request(BASES['sql'], 'GET', '/health', timeout=2)
            if health['httpStatus'] == 200: break
            time.sleep(.5)
        require(health['httpStatus'] == 200 and health['jsonObject'], 'SQL_HTTP_STARTUP_REQUIRES_REVIEW')
        h = health['body']
        require(h['sourceFiles'] == self.native_sources and h['journalMode'] == 'wal' and h['synchronous'] == 2
            and h['seed']['seedInputSHA256'] == seed_sha and h['registrySHA256'] == self.activation['registrySHA256']
            and h['toolFiles'] == {k:v for k,v in self.tools.items() if k in ('sql_reference_v2.py','sql_http_reference_v2.py')}, 'MATCHED_SQL_RUNTIME_DIFFERS')
        require(self.raw_get('/consent/active/'+self.patient,'ConsentManager','sql')['policy'] == self.policy, 'SQL_INITIAL_POLICY_DIFFERS')
        for role in ('RequesterA','RequesterB'):
            require(self.raw_get('/auth/me',role,'sql')['user']['actorId'] == self.roles[role], 'SAME_AUTHENTICATED_SESSION_REQUIRED')
        self.public_file('SQL-HEALTH.json', acceptance.json_bytes(h))
        print('SQL_HTTP=READY|WAL=wal|SYNCHRONOUS=FULL|MATCHED_AUTH=PASS', flush=True)

    def validate(self, envelope, response, backend, outcome):
        label, role, purpose, decision, reason = outcome
        require(response['httpStatus'] == 200 and response['jsonObject'] and response['body'].get('status') == 'committed', 'EXPECTED_COMMITTED_MEASURED_RESPONSE')
        row = response['body']['receipt']; rid = acceptance.observed_receipt_id(envelope['payload'])
        expect = {'version': self.policy['version'], 'decision': decision, 'reason': reason,
            'event': 'ACCESS_GRANTED' if decision == 'GRANTED' else 'ACCESS_DENIED', 'publicationId': self.publication['id'],
            'targetCID': self.publication['bundleCID'], 'policyHash': self.policy_hash}
        if backend == 'fabric':
            acceptance.validate_receipt(row, {'payload': envelope['payload'], 'expect': expect}, self.actors[self.roles[role]], self.context)
        else:
            intent = json.loads(envelope['payload']['body']); actor = self.actors[self.roles[role]]
            require(row.get('storageBackend') == 'EAL_SQL_REFERENCE_V1' and re.fullmatch(r'sql-[0-9a-f]{32}', row.get('sqlCommitId',''))
                and not any(row.get(k) for k in ('txId','issuerId','issuerMSPID','issuerCertificateSHA256')), 'SQL_PROVENANCE_MUST_NOT_IMPERSONATE_FABRIC')
            fields = {'id': rid, 'signedRequestJSON': envelope['payload']['body'], 'actorSignature': envelope['payload']['signature'],
                'actorId': actor['actorId'], 'actorOrg': actor['organization'], 'actorRole': actor['role'],
                'requestOrg': actor['organization'], 'patientPseudoId': self.patient, 'profileVersion': self.profile,
                'registrySHA256': self.activation['registrySHA256'], 'decision': decision, 'reason': reason,
                'publishReceiptId': self.publication['id'], 'targetCID': self.publication['bundleCID'], 'resourceType': 'Observation',
                'purpose': purpose, 'policyVersion': str(self.policy['version']), 'policyHash': self.policy_hash,
                'policySnapshotJSON': json.dumps(self.policy, separators=(',',':'))}
            require(all(row.get(k) == v for k,v in fields.items()), 'SQL_RECEIPT_SEMANTICS_DIFFER')
            require(datetime.fromisoformat(intent['issuedAt']) <= datetime.fromisoformat(row['txTimestamp'].replace('Z','+00:00')) <= datetime.fromisoformat(intent['expiresAt']), 'SQL_RECEIPT_OUTSIDE_SIGNED_LIFETIME')
        require(response['body']['receiptId'] == rid, 'RETURNED_RECEIPT_ID_DIFFERS')
        return row

    def measure(self):
        serial = 0
        for outcome in http.OUTCOMES:
            for clients in (1,5,10):
                # One warmup microbatch, then ten measured requests per arm.
                for wave in range(-1, 10 // clients):
                    warmup = wave == -1; role = outcome[1]; actor = self.roles[role]
                    # Auth refresh is outside timing and uses one common token
                    # against both services. No previously sent write is retried.
                    if serial and serial % 10 == 0: self.login()
                    envelopes = [{'actorId': actor, 'payload': self.signer.sign(self.keys[actor], actor, 'ACCESS_EVALUATE', self.patient,
                        {'publishReceiptId': self.publication['id'], 'targetPart': 'bundle', 'purpose': outcome[2]}, self.profile)} for _ in range(clients)]
                    order = http.paired_order(serial)
                    item = {'index': serial, 'outcome': outcome[0], 'clients': clients, 'repeat': 1, 'warmup': warmup,
                        'order': order, 'envelopes': envelopes, 'arms': {}}
                    self.state['batches'].append(item); self.save()
                    self.event({'stage': 'paired-intent', 'batch': item})
                    for backend in order:
                        item['arms'][backend] = {'intent': True}; self.save()
                        remaining = min((datetime.fromisoformat(json.loads(e['payload']['body'])['expiresAt']) - acceptance.utcnow()).total_seconds() for e in envelopes)
                        require(remaining > 135, 'UNSENT_PAIRED_ARM_NEAR_EXPIRY_NO_RESIGNING')
                        responses = http.batch(BASES[backend], envelopes, self.tokens)
                        item['arms'][backend]['responses'] = responses; self.save()
                        for index, (envelope, response) in enumerate(zip(envelopes, responses)):
                            passed, error = True, None
                            try: self.validate(envelope, response, backend, outcome)
                            except (preparation.PreparationError, ValueError, KeyError, TypeError) as failure:
                                passed, error = False, str(failure) if isinstance(failure, preparation.PreparationError) else type(failure).__name__
                            row = {'batch': serial, 'index': index, 'backend': backend, 'outcome': outcome[0], 'clients': clients,
                                'repeat': 1, 'warmup': warmup, 'elapsedNs': response['elapsedNs'], 'httpStatus': response['httpStatus'],
                                'requestSHA256': response['requestSHA256'], 'receiptId': acceptance.observed_receipt_id(envelope['payload']),
                                'passed': passed, 'error': error, 'response': response}
                            self.rows.append(row); self.event({'stage': 'measurement', **row})
                        require(all(r['passed'] for r in self.rows if r['batch'] == serial), 'PRESERVED_MEASUREMENT_FAILURE_NO_AUTOMATIC_RETRY')
                    for a, b in zip(item['arms']['fabric']['responses'], item['arms']['sql']['responses']):
                        require(a['requestSHA256'] == b['requestSHA256'], 'PAIRED_WIRE_REQUESTS_DIFFER')
                        left, right = projection(a['body']['receipt']), projection(b['body']['receipt'])
                        left.pop('txTimestamp'); right.pop('txTimestamp')
                        require(left == right, 'PAIRED_RECEIPT_PROJECTIONS_DIFFER')
                    item['complete'] = True; self.save(); serial += 1
                print('CONDITION='+outcome[0]+'|CLIENTS='+str(clients)+'|MEASURED=10/10_PER_BACKEND', flush=True)

    def finish(self):
        current = self.raw_get('/consent/active/' + self.patient, 'ConsentManager')['policy']
        require(current == self.policy, 'UNRELATED_CONSENT_WRITER_DETECTED')
        rows = self.timeline('after-measurement')
        measured = {r['receiptId']: r['response']['body']['receipt'] for r in self.rows if r['backend'] == 'fabric' and r['passed']}
        source = {r['id']:r for r in read_json(self.public / 'SQL-SEED.json')['receipts']}
        require({r['id']:r for r in rows} == {**source, **measured} and len(measured) == 138, 'EXACT_FABRIC_PILOT_HISTORY_REQUIRED')
        setup = self.state['mutations']['setup']['receipt']
        self.mutate('cleanup', 'CONSENT_REVOKE', {'expectedVersion': self.policy['version']}, {'version': self.policy['version']+1,
            'decision': 'REVOKED', 'event': 'CONSENT_REVOKE', 'previousPolicy': self.policy,
            'previousHash': setup['policyHash'], 'previousSnapshot': setup['policySnapshotJSON']})
        code = "from sql_reference_v2 import SQLReference;import os,json;from pathlib import Path;from datetime import datetime,timezone;db=SQLReference(Path(os.environ['EAL_SQL_DATABASE']),Path(os.environ['EAL_ACTOR_REGISTRY_PATH']).read_bytes(),os.environ['PROFILE_VERSION'],lambda:datetime.now(timezone.utc).isoformat());db.backup('/sql-data/final-snapshot.sqlite');print(json.dumps(db.export()))"
        exported = json.loads(self.calls.run('sql-final-export', ['docker','exec',self.sql_name,'python','-c',code]))
        expected = {**source, **{r['receiptId']:r['response']['body']['receipt'] for r in self.rows if r['backend'] == 'sql' and r['passed']}}
        require(len(exported['receipts']) == len(expected) and all(projection(r) == projection(expected[r['id']]) for r in exported['receipts']), 'EXACT_SQL_PILOT_HISTORY_REQUIRED')
        self.public_file('SQL-EXPORT.json', acceptance.json_bytes(exported))
        self.calls.run('copy-sql-consistent-snapshot', ['docker','cp',self.sql_name+':/sql-data/final-snapshot.sqlite',str(self.public/'SQL-SNAPSHOT.sqlite')])
        self.public_file('PEER-HEIGHTS-AFTER.json', acceptance.json_bytes(self.probe('heights')))
        require(self.engine.inspect('eal-api')['Id'] == self.state['originalAPI'] and self.engine.inspect('eal-ui')['Id'] == self.state['originalUI'], 'CANONICAL_SERVICES_CHANGED')
        self.state['complete'] = True; self.save()

    def archive(self, error):
        records = self.records()
        rows = [{k:v for k,v in r.items() if k not in ('stage','execution','at')} for r in records if r.get('stage') == 'measurement']
        expected_rows = all(sum(r['backend']==b and r['warmup']==w for r in rows)==n
            for b in BASES for w,n in ((False,90),(True,48))) and len(rows)==276
        report = {'schema': SCHEMA, 'result': 'PASS' if self.state['complete'] and error is None and expected_rows and all(r['passed'] for r in rows) else 'INCOMPLETE',
            'error': error, 'pilotOnly': True, 'expectedMeasuredPerBackend': 90, 'expectedWarmupsPerBackend': 48,
            'observedMeasured': {b:sum(r['backend']==b and not r['warmup'] for r in rows) for b in BASES},
            'failuresIncludingWarmups': sum(not r['passed'] for r in rows), 'conditions': http.summarize(rows),
            'canonicalPolicyRevokedAfterSuccess': bool(self.state.get('mutations',{}).get('cleanup',{}).get('receipt')),
            'automaticWriteRetries': 0, 'fullNativeBlockAudit': 'NOT_PERFORMED_FOR_PERFORMANCE_CAPTURE',
            'nextAction': 'REVIEW_PILOT_BEFORE_PREREGISTERING_FULL_RUN', 'capturedAt': acceptance.utcnow().isoformat()}
        self.public_file('REPORT-'+self.execution+'.json', acceptance.json_bytes(report))
        files = sorted(p for p in self.public.iterdir() if p.is_file() and p.suffix != '.sha256')
        manifest = ''.join(digest(p.read_bytes())+'  '+p.name+'\n' for p in files)
        self.public_file('MANIFEST-'+self.execution+'.sha256', manifest.encode())
        output = Path('/mnt/c/Users/khcha/Downloads') / ('EAL_matched_http_pilot_'+self.execution+'.zip')
        with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(self.public.iterdir()):
                if path.is_file(): archive.write(path, self.public.name+'/'+path.name)
        print('MATCHED_HTTP_PILOT='+report['result'], flush=True)
        print('MEASURED='+json.dumps(report['observedMeasured']), flush=True)
        print('ZIP_READY='+str(output), flush=True); print('ZIP_SHA256='+digest(output.read_bytes()), flush=True)
        if error: print('ERROR='+error, flush=True)
        return report['result'] == 'PASS'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--activation-report', type=Path, required=True); parser.add_argument('--activation-sha256', required=True)
    parser.add_argument('--status', action='store_true', help='Archive preserved observations only; never submit/retry writes')
    args = parser.parse_args(); run = Pilot(args.activation_report, args.activation_sha256)
    with (run.client_private / 'matched-http-exclusive.lock').open('a') as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise preparation.PreparationError('ANOTHER_MATCHED_HTTP_PROCESS_IS_ACTIVE')
        error = None
        try:
            if not args.status:
                run.preflight(); run.setup(); run.measure(); run.finish()
        except Exception as failure:
            error = str(failure) if isinstance(failure, preparation.PreparationError) else type(failure).__name__
        finally:
            if hasattr(run,'engine') and run.state.get('sqlContainer'):
                try: run.engine.call('POST','/containers/'+run.state['sqlContainer']+'/stop?t=10')
                except Exception: run.event({'stage':'sql-stop', 'result':'REVIEW_REQUIRED'})
        return 0 if run.archive(error) else 1


if __name__ == '__main__':
    try: sys.exit(main())
    except preparation.PreparationError as failure:
        print('ERROR='+str(failure), file=sys.stderr); sys.exit(1)
