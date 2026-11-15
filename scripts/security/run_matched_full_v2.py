#!/usr/bin/env python3
"""Five sealed operational rounds on the reviewed SQLite image and live EAL.

No application rebuild, chaincode upgrade, new publication or write retry.
Completed rounds are reusable; an incomplete started round is preserved for
review, including any HTTP failure or unknown outcome. Use --status after a cut.
"""
import argparse
from datetime import datetime, timedelta
import fcntl
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from scripts.security import run_matched_http_v2 as pilot
from scripts.security import prepare_sqlite_baseline_v2 as baseline
from scripts.experiments import matched_full_v2 as full
from scripts.experiments import sqlite_baseline_v2 as sqlite_runtime

acceptance, activation, preparation = pilot.acceptance, pilot.activation, pilot.preparation
require, digest, read_json = pilot.require, pilot.digest, pilot.read_json
http = pilot.http

SQL_EXPORT = r'''
from sql_reference_v2 import SQLReference
import os,json
from pathlib import Path
from datetime import datetime,timezone
db=SQLReference(Path(os.environ['EAL_SQL_DATABASE']),Path(os.environ['EAL_ACTOR_REGISTRY_PATH']).read_bytes(),os.environ['PROFILE_VERSION'],lambda:datetime.now(timezone.utc).isoformat())
db.backup('/sql-data/final-snapshot.sqlite')
print(json.dumps(db.export(),separators=(',',':')))
'''


def reviewed_history(archive):
    # Reuse the original CRC, complete manifest and fixed SHA256 checks.
    value = baseline.read_pilot(archive)
    with zipfile.ZipFile(archive) as source:
        name = next(n for n in source.namelist() if n.endswith('/OBSERVATIONS.jsonl'))
        events = [json.loads(line) for line in source.read(name).splitlines()]
    accesses = [r['response']['body']['receipt'] for r in events if r.get('stage') == 'measurement' and r['backend'] == 'fabric']
    cleanup = [r['response']['body']['receipt'] for r in events if r.get('stage') == 'mutation-response' and r['slot'] == 'cleanup']
    rows = value['seed']['receipts'] + accesses + cleanup
    require(len(accesses) == 138 and len(cleanup) == 1 and len(rows) == len({r['id'] for r in rows}) == 254
        and cleanup[0]['policyVersion'] == '65' and json.loads(cleanup[0]['policySnapshotJSON'])['enabled'] is False,
        'REVIEWED_POST_PILOT_HISTORY_REQUIRED')
    return rows


def verify_baseline(path, expected_image, act_sha, client_private):
    value = read_json(path)
    pins = {f: digest((ROOT / 'scripts/experiments' / f).read_bytes()) for f in baseline.FILES}
    pins['prepare_sqlite_baseline_v2.py'] = digest(Path(baseline.__file__).read_bytes())
    build, compat = value.get('libraryBuild', {}), value.get('compatibility', {})
    require(value.get('schema') == 'EAL_CORRECTED_SQLITE_BASELINE_V1' and value.get('result') == 'READY'
        and value.get('activationSHA256') == act_sha and value.get('previousPilotSHA256') == baseline.PILOT_SHA256
        and value.get('image', {}).get('id') == expected_image and value.get('sourcePins') == pins
        and build.get('version') == sqlite_runtime.VERSION and build.get('sourceId') == sqlite_runtime.SOURCE_ID
        and build.get('librarySHA256') == full.LIBRARY_SHA256 and build.get('sqlite3cSHA3_256') == sqlite_runtime.C_SHA3_256
        and compat.get('result') == 'PASS' and compat.get('replayedAccessProjections') == 138
        and compat.get('runtime', {}).get('librarySHA256') == full.LIBRARY_SHA256
        and all(value.get(k) == 0 for k in ('newFabricTransactions', 'newHTTPBusinessPosts', 'performanceSamples')),
        'REVIEWED_SQL_BASELINE_OR_SOURCES_CHANGED')
    name = 'sqlite-baseline-3541-' + full.LIBRARY_SHA256[:12] + '-' + act_sha[:8]
    owner = digest(json.dumps({'activation': act_sha, 'library': full.LIBRARY_SHA256, 'sources': pins}, sort_keys=True).encode())
    state = read_json(client_private / name / 'state.json')
    require(state.get('complete') is True and state.get('owner') == owner and state.get('image') == expected_image,
        'LOCAL_CORRECTED_BASELINE_JOURNAL_DIFFERS')
    return value


def source_pins():
    paths = [Path(__file__), ROOT / 'scripts/experiments/collect_host_telemetry_v2.py']
    paths += [Path(m.__file__) for m in (full, pilot, baseline, sqlite_runtime,
        acceptance, activation, preparation, pilot.capture, http)]
    return {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in paths}


class Round(pilot.Pilot):
    def __init__(self, args, repeat):
        # Do not invoke Pilot.__init__: its journals, image and counts belong to
        # the unchanged pilot, not to this new five-round experiment.
        self.activation_path, self.activation_sha = args.activation_report, args.activation_sha256
        self.activation, self.prepared, self.preparation_dir, self.signer = acceptance.read_context(self.activation_path, self.activation_sha)
        self.client_private = self.preparation_dir.parent
        self.baseline = verify_baseline(args.baseline_report, args.baseline_image, self.activation_sha, self.client_private)
        self.plan = full.plan(); full.validate_plan(self.plan)
        self.schedule = self.plan['rounds'][repeat - 1]
        self.repeat = repeat
        self.name = 'matched-full-v2-' + self.activation_sha[:12] + '-' + digest(http.canonical(self.plan))[:12]
        self.campaign = Path.home() / 'eal-experiment-runs' / self.name
        self.campaign.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.private = self.client_private / self.name / ('round-' + str(repeat).zfill(2))
        self.private.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.public = self.campaign / self.private.name
        self.public.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.private / 'journal.json'
        self.execution = acceptance.utcnow().strftime('%Y%m%dT%H%M%S%fZ')
        self.calls = activation.Calls(self.private / 'logs')
        pins = source_pins()
        binding = {'schema': full.SCHEMA, 'activationSHA256': self.activation_sha, 'repeat': repeat,
            'planSHA256': digest(http.canonical(self.plan)), 'baselineSHA256': digest(args.baseline_report.read_bytes()),
            'sqlImage': args.baseline_image, 'sourcePins': pins}
        self.state = read_json(self.path) if self.path.exists() else {**binding, 'lastBlock': 0,
            'name': self.name + '-r' + str(repeat), 'started': False, 'complete': False, 'mutations': {}}
        require(all(self.state.get(k) == v for k, v in binding.items()), 'PRESERVED_ROUND_OR_SOURCE_MISMATCH')
        self.tokens, self.keys, self.secrets = {}, {}, []
        self.transport = acceptance.Transport()
        self.identity = Path(self.prepared['enrollment']['identityDirectory'])
        actors_raw = (self.identity / 'actors.json').read_bytes()
        require(digest(actors_raw) == self.activation['registrySHA256'], 'ENROLLED_REGISTRY_CHANGED')
        registry = json.loads(actors_raw)
        self.actors = {r['actorId']: r for r in registry['actors']}
        self.roles = pilot.aliases(registry)
        patients = self.prepared['enrollment']['patients']
        require(len(patients) == 1 and len(self.actors) == 6
            and all(patients[0] in a['patients'] for a in self.actors.values()), 'ONE_ENROLLED_PATIENT_REQUIRED')
        self.patient, self.profile = patients[0], self.prepared['deployment']['settings']['PROFILE_VERSION']
        self.context = {k: self.prepared['deployment'][k] for k in ('gatewayMSP', 'gatewayCertificateSHA256')}
        self.context['registrySHA256'] = digest(actors_raw)
        self.sql_name = 'eal-sql-http-full-' + self.activation_sha[:12] + '-r' + str(repeat)
        self.volume = self.sql_name.replace('-', '_')
        self.telemetry = None
        self.rows = []
        self.public_file('PLAN.json', http.canonical(self.plan))
        self.public_file('BINDING.json', http.canonical(binding))
        self.public_file('BASELINE.json', args.baseline_report.read_bytes())
        self.public_file('activation-report.json', self.activation_path.read_bytes())
        self.public_file('actors.json', actors_raw)
        self.store = full.BatchStore(self.public, self.public_file)
        if self.state['complete']:
            require(digest((self.public / 'ROUND.json').read_bytes()) == self.state.get('roundReportSHA256'),
                'SEALED_ROUND_REPORT_CHANGED')

    def public_file(self, name, raw):
        (self.public / name).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        super().public_file(name, raw)

    def event(self, value):
        # Constant-size tail check; never reread the growing journal per sample.
        path = self.public / 'OBSERVATIONS.jsonl'
        if path.exists() and path.stat().st_size:
            with path.open('rb') as stream:
                stream.seek(-1, 2)
                require(stream.read(1) == b'\n', 'TRUNCATED_OBSERVATION_JOURNAL_REQUIRES_REVIEW')
        with path.open('ab') as stream:
            stream.write(http.canonical(self.clean({'execution': self.execution, 'at': acceptance.utcnow().isoformat(), **value})) + b'\n')
            stream.flush(); os.fsync(stream.fileno())

    def refresh(self, roles):
        roster = read_json(self.client_private / 'credentials.json')
        for role in roles:
            actor = self.actors[self.roles[role]]
            row = next(r for r in roster if r['actorId'] == actor['actorId'])
            self.secrets.append(row['password'])
            response = self.transport.request('POST', '/auth/login', {'username': row['username'], 'password': row['password']})
            require(response['httpStatus'] == 200 and response['jsonObject'], 'UNTIMED_SESSION_REFRESH_FAILED')
            user, token = response['body']['user'], response['body']['token']
            require(all(user.get(k) == actor[k] for k in ('actorId', 'organization', 'role', 'patients', 'publicKeySPKI')),
                'REFRESHED_SESSION_ACTOR_DIFFERS')
            self.tokens[actor['actorId']] = token; self.secrets.append(token)

    def expected_before(self, archive):
        if self.repeat == 1: return reviewed_history(archive)
        previous = self.campaign / ('round-' + str(self.repeat - 1).zfill(2))
        report = read_json(previous / 'ROUND.json')
        require(report.get('result') == 'PASS' and report.get('repeat') == self.repeat - 1,
            'PREVIOUS_SEALED_ROUND_REQUIRED')
        raw = (previous / 'fabric-timeline-after-cleanup.json').read_bytes()
        require(digest(raw) == report['finalFabricTimelineSHA256'], 'PREVIOUS_ROUND_HISTORY_CHANGED')
        return json.loads(raw)

    def preflight_full(self, archive):
        require(not self.state['started'], 'STARTED_INCOMPLETE_ROUND_USE_STATUS_NO_RETRY')
        expected = self.expected_before(archive)
        active = subprocess.run(['pgrep', '-af', r'node.*run-ui-workflow-collection[.]mjs|python.*run_(signed_races[^ ]*|race|history|content|matched_http_v2)[.]py'], capture_output=True, text=True)
        require(active.returncode == 1 and not active.stdout, 'ANOTHER_EXPERIMENT_MUST_FINISH_FIRST')
        endpoint = os.environ.get('DOCKER_HOST') or json.loads(self.calls.run('docker-context', ['docker', 'context', 'inspect', '--format', '{{json .Endpoints.docker.Host}}']))
        self.engine = activation.Engine(endpoint)
        facts = pilot.capture.validate_live(self, self.engine)
        require(len(set(facts['heights'].values())) == 1
            and abs((acceptance.utcnow() - datetime.fromisoformat(facts['capturedAt'])).total_seconds()) < 5,
            'PEER_HEIGHTS_OR_GATEWAY_CLOCK_DIFFER')
        require(self.engine.image(self.state['sqlImage'])['Id'] == self.state['sqlImage']
            and self.baseline['image']['base'] == self.activation['images']['api'], 'PINNED_SQL_IMAGE_OR_BASE_CHANGED')
        require(self.engine.inspect(self.sql_name, missing=True) is None
            and self.engine.inspect(self.sql_name + '-seed', missing=True) is None
            and self.engine.call('GET', '/volumes/' + self.volume, missing=True) is None, 'EXISTING_ROUND_RESOURCES_REQUIRE_REVIEW')
        require(shutil.disk_usage(self.public).free > 1024**3, 'ONE_GIB_FREE_EXPERIMENT_STORAGE_REQUIRED')
        source_commit = self.calls.run('full-runner-source-commit', ['git', '-C', str(ROOT), 'rev-parse', 'HEAD']).strip()
        require(len(source_commit) == 40 and not self.calls.run('full-runner-source-changes', ['git', '-C', str(ROOT), 'status', '--porcelain']).strip(),
            'CLEAN_PINNED_OPERATOR_WORKTREE_REQUIRED')
        self.login()
        self.source_receipts = self.timeline('before-setup')
        require({r['id']: r for r in self.source_receipts} == {r['id']: r for r in expected}, 'UNJOURNALED_PATIENT_HISTORY_REQUIRES_REVIEW')
        policy = self.raw_get('/consent/active/' + self.patient, 'ConsentManager')['policy']
        latest = max((r for r in self.source_receipts if r.get('docType') == 'ConsentReceipt'), key=lambda r: int(r['policyVersion']))
        require(json.loads(latest['policySnapshotJSON']) == policy and policy['enabled'] is False
            and policy['version'] == 65 + 2 * (self.repeat - 1), 'EXPECTED_DISABLED_POLICY_VERSION_REQUIRED')
        pubs = [r for r in self.source_receipts if r.get('docType') == 'PublishReceipt']
        require(len(pubs) == 1 and pubs[0].get('resourceType') == 'Observation' and pubs[0].get('bundleCID'), 'EXISTING_OBSERVATION_PUBLICATION_REQUIRED')
        self.publication = pubs[0]
        self.api = self.engine.inspect('eal-api')
        self.secrets.extend(v.split('=', 1)[1] for v in self.api['Config']['Env'] if v.startswith('EAL_AUTH_SECRET='))
        self.originals = {role: self.engine.inspect('eal-' + role) for role in ('api', 'ui')}
        self.state.update(previousPolicyReceipt=latest, originalAPI=self.api['Id'], originalUI=self.originals['ui']['Id'])
        files = {r['path']: r['sha256'] for r in self.prepared['source']['files']}
        self.native_sources = {name: files['services/api/' + name] for name in pilot.NATIVE_FILES}
        require(all(digest((self.preparation_dir / 'source/services/api' / n).read_bytes()) == s
            for n, s in self.native_sources.items()), 'FROZEN_HTTP_SOURCE_CHANGED')
        names = self.calls.run('reviewed-container-names', ['docker', 'ps', '--format', '{{.Names}}']).splitlines()
        infra = {'eal-api', 'eal-ui', 'eal-hapi-fhir', 'eal-hapi-postgres', 'eal-ipfs', 'couchdb0', 'couchdb1',
            'orderer.example.com', 'orderer2.example.com', 'orderer3.example.com'} | {p[0] for p in preparation.PEERS}
        self.container_names = sorted(infra | {n for n in names if n.startswith('dev-peer') and ('receipts_' in n or 'provenance_' in n)})
        require(infra <= set(names), 'REVIEWED_BACKGROUND_SERVICES_MUST_BE_RUNNING')
        self.public_file('ENVIRONMENT.json', acceptance.json_bytes({'preflight': facts, 'python': platform.python_version(),
            'platform': platform.platform(), 'cpuCount': os.cpu_count(), 'deployedSourceCommit': self.prepared['source']['commit'],
            'images': self.activation['images'], 'sqlImage': self.state['sqlImage'],
            'apiLimits': {k: self.api['HostConfig'].get(k) for k in ('Memory', 'MemorySwap', 'NanoCpus', 'CpuQuota', 'CpuPeriod', 'CpusetCpus')},
            'hardware': {n: Path('/proc/' + n).read_text() for n in ('meminfo', 'cpuinfo', 'version')},
            'backgroundContainers': self.container_names, 'historyReceiptsBeforeSetup': len(self.source_receipts),
            'operatorSourceCommit': source_commit,
            'planSHA256': self.state['planSHA256'], 'capturedAt': acceptance.utcnow().isoformat()}))
        # Persist the start boundary before any business mutation or new volume.
        self.state['started'] = True; self.state['startedAt'] = acceptance.utcnow().isoformat(); self.save()
        print('ROUND=' + str(self.repeat) + '/5|PREFLIGHT=PASS|HISTORY=' + str(len(expected)), flush=True)

    def setup_full(self):
        previous = self.state['previousPolicyReceipt']; old = json.loads(previous['policySnapshotJSON'])
        parameters = {'allowedOrgs': [self.actors[self.roles['RequesterA']]['organization']], 'resourceTypes': ['Observation'],
            'purpose': 'treatment', 'enabled': True, 'validFrom': (acceptance.utcnow() - timedelta(hours=1)).isoformat(),
            'validUntil': (acceptance.utcnow() + timedelta(days=7)).isoformat(), 'expectedVersion': old['version']}
        setup = self.mutate('setup', 'CONSENT_UPSERT', parameters, {'version': old['version'] + 1, 'decision': 'UPDATED',
            'event': 'CONSENT_UPDATE', 'previousHash': previous['policyHash'], 'previousSnapshot': previous['policySnapshotJSON']})
        self.policy, self.policy_hash = json.loads(setup['policySnapshotJSON']), setup['policyHash']
        rows = self.timeline('seed')
        require({r['id']: r for r in rows} == {r['id']: r for r in self.source_receipts + [setup]}, 'UNJOURNALED_SETUP_HISTORY_REQUIRES_REVIEW')
        seed = {'registrySHA256': self.activation['registrySHA256'], 'patient': self.patient, 'policy': self.policy, 'receipts': rows}
        self.public_file('SQL-SEED.json', http.canonical(seed)); seed_sha = digest(http.canonical(seed))
        self.engine.call('POST', '/volumes/create', {'Name': self.volume, 'Labels': {'eal.research.owner': self.state['name']}})
        config = pilot.sidecar_configuration(self.api, self.state['sqlImage'], self.state['name'], self.volume, seed_sha, self.native_sources)
        config['Labels']['eal.research.schema'] = full.SCHEMA
        helper = json.loads(json.dumps(config)); helper['Cmd'] = ['sleep', '1800']
        helper['HostConfig'].pop('PortBindings'); helper['HostConfig']['NetworkMode'] = 'none'
        value = self.engine.call('POST', '/containers/create?name=' + self.sql_name + '-seed', helper)
        self.state['seedHelper'] = value['Id']; self.save()
        self.engine.call('POST', '/containers/' + value['Id'] + '/start')
        try:
            meta = json.loads(self.calls.run('initialize-isolated-sql-history', ['docker', 'exec', '-i', self.sql_name + '-seed',
                'python', '/opt/eal-sql/seed_sql_http_v2.py'], seed, timeout=1200))
        finally: self.engine.call('POST', '/containers/' + value['Id'] + '/stop?t=5')
        require(meta['seedInputSHA256'] == seed_sha, 'SEED_DIGEST_DIFFERS')
        self.public_file('SQL-SEED-METADATA.json', acceptance.json_bytes(meta))
        value = self.engine.call('POST', '/containers/create?name=' + self.sql_name, config)
        self.state['sqlContainer'] = value['Id']; self.save()
        self.engine.call('POST', '/containers/' + value['Id'] + '/start')
        for _ in range(60):
            health = http.request(pilot.BASES['sql'], 'GET', '/health', timeout=2)
            if health['httpStatus'] == 200: break
            time.sleep(.5)
        require(health['httpStatus'] == 200 and health['jsonObject'], 'SQL_HTTP_STARTUP_REQUIRES_REVIEW')
        h = health['body']
        require(h['sourceFiles'] == self.native_sources and h['journalMode'] == 'wal' and h['synchronous'] == 2
            and h['seed']['seedInputSHA256'] == seed_sha and h['registrySHA256'] == self.activation['registrySHA256']
            and h['toolFiles'] == {n: digest((ROOT / 'scripts/experiments' / n).read_bytes()) for n in ('sql_reference_v2.py', 'sql_http_reference_v2.py')},
            'MATCHED_SQL_RUNTIME_DIFFERS')
        build = http.request(pilot.BASES['sql'], 'GET', '/health/sqlite-build')
        require(build['httpStatus'] == 200 and build['jsonObject'] and build['body']['version'] == sqlite_runtime.VERSION
            and build['body']['sourceId'] == sqlite_runtime.SOURCE_ID and build['body']['librarySHA256'] == full.LIBRARY_SHA256,
            'ACTUALLY_LOADED_SQLITE_BUILD_DIFFERS')
        require(self.raw_get('/consent/active/' + self.patient, 'ConsentManager', 'sql')['policy'] == self.policy, 'SQL_INITIAL_POLICY_DIFFERS')
        for role in ('RequesterA', 'RequesterB'):
            require(self.raw_get('/auth/me', role, 'sql')['user']['actorId'] == self.roles[role], 'SAME_AUTHENTICATED_SESSION_REQUIRED')
        self.public_file('SQL-HEALTH.json', acceptance.json_bytes(h))
        self.public_file('SQLITE-RUNTIME.json', acceptance.json_bytes(build['body']))
        print('SQL_HTTP=READY|SQLITE=3.54.1|WAL=wal|SYNCHRONOUS=FULL', flush=True)

    def start_telemetry(self):
        self.telemetry_log = (self.private / 'telemetry-errors.log').open('xb')
        self.telemetry = subprocess.Popen([sys.executable, str(ROOT / 'scripts/experiments/collect_host_telemetry_v2.py'),
            '--output', str(self.public / 'TELEMETRY.jsonl'), '--sql-container', self.sql_name,
            '--containers', *self.container_names, self.sql_name], stdout=self.telemetry_log, stderr=subprocess.STDOUT)
        # Readiness is outside measurement. A missing collector must not silently
        # produce a fully instrumented result label.
        for _ in range(80):
            require(self.telemetry.poll() is None, 'TELEMETRY_START_FAILED')
            path = self.public / 'TELEMETRY.jsonl'
            if path.exists() and path.stat().st_size: return
            time.sleep(.25)
        raise preparation.PreparationError('TELEMETRY_NOT_READY')

    def measure_full(self):
        self.start_telemetry()
        for condition in self.schedule['conditions']:
            outcome = next(o for o in http.OUTCOMES if o[0] == condition['outcome'])
            clients, role = condition['clients'], outcome[1]
            self.refresh(('RequesterA', 'RequesterB'))
            attempts = 0
            for planned in condition['batches']:
                require(self.telemetry.poll() is None, 'TELEMETRY_STOPPED_DURING_MEASUREMENT')
                actor = self.roles[role]
                envelopes = [{'actorId': actor, 'payload': self.signer.sign(self.keys[actor], actor, 'ACCESS_EVALUATE', self.patient,
                    {'publishReceiptId': self.publication['id'], 'targetPart': 'bundle', 'purpose': outcome[2]}, self.profile)} for _ in range(clients)]
                item = {**planned, 'outcome': outcome[0], 'clients': clients, 'repeat': self.repeat, 'envelopes': envelopes}
                def send(backend, values):
                    remaining = min((datetime.fromisoformat(json.loads(e['payload']['body'])['expiresAt']) - acceptance.utcnow()).total_seconds() for e in values)
                    require(remaining > 135, 'UNSENT_PAIRED_ARM_NEAR_EXPIRY_NO_RESIGNING')
                    return self.clean(http.batch(pilot.BASES[backend], values, self.tokens))
                rows = self.store.execute(item, send, lambda e, r, b: self.validate(e, r, b, outcome))
                self.rows.extend(rows)
                self.state['lastSealedBatch'] = planned['index']; self.save()
                if not planned['warmup']:
                    attempts += clients
                    if attempts % 10 == 0:
                        print('ROUND=' + str(self.repeat) + '|CONDITION=' + outcome[0] + '|CLIENTS=' + str(clients)
                            + '|MEASURED=' + str(attempts) + '/100_PER_BACKEND', flush=True)
            self.event({'stage': 'condition-complete', 'outcome': outcome[0], 'clients': clients, 'measuredPerBackend': attempts})

    def stop_telemetry(self):
        if self.telemetry is not None:
            if self.telemetry.poll() is None:
                self.telemetry.terminate()
                try: self.telemetry.wait(timeout=25)
                except subprocess.TimeoutExpired: self.telemetry.kill(); self.telemetry.wait(timeout=5)
            self.telemetry_log.close()

    def finish_full(self):
        self.stop_telemetry()
        rows, unsealed = self.store.inspect()
        full.validate_round_rows(rows, self.repeat)
        require(not unsealed and len(rows) == 1896 and all(r['passed'] for r in rows)
            and all(sum(r['backend'] == b and r['warmup'] == w for r in rows) == n
                for b in pilot.BASES for w, n in ((False, 900), (True, 48))), 'EXACT_ROUND_MEASUREMENT_COUNTS_REQUIRED')
        self.refresh(('ConsentManager',))
        require(self.raw_get('/consent/active/' + self.patient, 'ConsentManager')['policy'] == self.policy, 'UNRELATED_CONSENT_WRITER_DETECTED')
        source = {r['id']: r for r in read_json(self.public / 'SQL-SEED.json')['receipts']}
        expected = {}
        for backend in pilot.BASES:
            observed = [row['body']['receipt'] for p in sorted((self.public / 'batches').glob('*/' + backend + '-responses.json')) for row in read_json(p)]
            require(len(observed) == len({r['id'] for r in observed}) == 948, 'DISTINCT_ROUND_NONCES_REQUIRED')
            expected[backend] = {**source, **{r['id']: r for r in observed}}
            require(len(expected[backend]) == len(source) + 948, 'REUSED_HISTORICAL_NONCE_DETECTED')
        actual = self.timeline('after-measurement')
        require({r['id']: r for r in actual} == expected['fabric'], 'EXACT_FABRIC_ROUND_HISTORY_REQUIRED')
        exported = json.loads(self.calls.run('sql-final-export', ['docker', 'exec', self.sql_name, 'python', '-c', SQL_EXPORT], timeout=120))
        require(len(exported['receipts']) == len(expected['sql']) and {r['id'] for r in exported['receipts']} == set(expected['sql'])
            and all(pilot.projection(r) == pilot.projection(expected['sql'][r['id']]) for r in exported['receipts'])
            and exported['currentPolicies'] == [self.policy] and len(exported['policyHistory']) == self.policy['version']
            and exported['consumedNonces'] == len(expected['sql']) - 1 and exported['sqliteVersion'] == sqlite_runtime.VERSION,
            'EXACT_SQL_ROUND_HISTORY_REQUIRED')
        self.public_file('SQL-EXPORT.json', acceptance.json_bytes(exported))
        self.calls.run('copy-sql-consistent-snapshot', ['docker', 'cp', self.sql_name + ':/sql-data/final-snapshot.sqlite', str(self.public / 'SQL-SNAPSHOT.sqlite')])
        setup = self.state['mutations']['setup']['receipt']
        cleanup = self.mutate('cleanup', 'CONSENT_REVOKE', {'expectedVersion': self.policy['version']},
            {'version': self.policy['version'] + 1, 'decision': 'REVOKED', 'event': 'CONSENT_REVOKE', 'previousPolicy': self.policy,
             'previousHash': setup['policyHash'], 'previousSnapshot': setup['policySnapshotJSON']})
        final = self.timeline('after-cleanup')
        require({r['id']: r for r in final} == {**expected['fabric'], cleanup['id']: cleanup}
            and self.raw_get('/consent/active/' + self.patient, 'ConsentManager')['policy'] == json.loads(cleanup['policySnapshotJSON'])
            and json.loads(cleanup['policySnapshotJSON'])['enabled'] is False, 'EXACT_DISABLED_CLEANUP_HISTORY_REQUIRED')
        self.public_file('PEER-HEIGHTS-AFTER.json', acceptance.json_bytes(self.probe('heights')))
        for role, old in self.originals.items():
            actual = self.engine.inspect('eal-' + role)
            require(all(actual[k] == old[k] for k in ('Id', 'Image', 'Config', 'HostConfig'))
                and {m['Destination']: m for m in actual['Mounts']} == {m['Destination']: m for m in old['Mounts']}
                and actual['State']['Running'], 'CANONICAL_SERVICE_CHANGED:' + role)
        telemetry = [json.loads(line) for line in (self.public / 'TELEMETRY.jsonl').read_bytes().splitlines()]
        require(telemetry[-1].get('kind') == 'stopped' and telemetry[-1]['samples'] >= 1
            and self.telemetry.returncode == 0, 'TELEMETRY_NOT_CLOSED_CLEANLY')
        report = {'schema': full.SCHEMA, 'result': 'PASS', 'repeat': self.repeat,
            'measuredPerBackend': 900, 'warmupsPerBackend': 48, 'failuresIncludingWarmups': 0,
            'conditions': full.describe(rows), 'finalFabricTimelineSHA256': digest((self.public / 'fabric-timeline-after-cleanup.json').read_bytes()),
            'finalPolicyVersion': cleanup['policyVersion'], 'finalPolicyEnabled': False,
            'sqlPolicyVersionBeforeNativeCleanup': self.policy['version'], 'historyReceiptsAfterCleanup': len(final),
            'automaticWriteRetries': 0, 'newPublications': 0, 'fullNativeBlockAudit': 'NOT_PERFORMED_FOR_PERFORMANCE_CAPTURE',
            'telemetrySampleCount': telemetry[-1]['samples'], 'capturedAt': acceptance.utcnow().isoformat()}
        report['telemetryProbeErrors'] = sum(r.get(k, {}).get('exitCode', 0) != 0 or 'error' in r.get(k, {})
            for r in telemetry for k in ('docker', 'sqlFiles'))
        report['telemetryHostReadErrors'] = sum(isinstance(value, dict) and 'error' in value
            for r in telemetry for value in r.get('host', {}).values())
        self.public_file('ROUND.json', acceptance.json_bytes(report))
        self.state['roundReportSHA256'] = digest((self.public / 'ROUND.json').read_bytes())
        self.state['complete'] = True; self.save()

    def capture_logs(self):
        if not self.state.get('startedAt'): return
        for name in ('eal-api', 'eal-ui', 'orderer.example.com', 'orderer2.example.com', 'orderer3.example.com', self.sql_name):
            try:
                response = subprocess.run(['docker', 'logs', '--timestamps', '--tail', '3000', '--since', self.state['startedAt'], name],
                    capture_output=True, text=True, timeout=15)
                value = {'container': name, 'exitCode': response.returncode,
                    'scope': 'At most the last 3000 stdout/stderr log lines since round start',
                    'stdout': response.stdout, 'stderr': response.stderr}
                self.public_file('logs/' + name + '-' + self.execution + '.json', acceptance.json_bytes(self.clean(value)))
            except (OSError, subprocess.TimeoutExpired):
                self.event({'stage': 'log-capture', 'container': name, 'result': 'UNAVAILABLE'})

    def archive_full(self, error=None):
        rows, unsealed = self.store.inspect()
        if self.state['complete']: full.validate_round_rows(rows, self.repeat)
        report = {'schema': full.SCHEMA, 'result': 'PASS' if self.state['complete'] and error is None and not unsealed else 'INCOMPLETE',
            'repeat': self.repeat, 'expectedMeasuredPerBackend': 900, 'expectedWarmupsPerBackend': 48,
            'observedMeasured': {b: sum(r['backend'] == b and not r['warmup'] for r in rows) for b in pilot.BASES},
            'failuresIncludingWarmups': sum(not r['passed'] for r in rows), 'unsealedBatches': unsealed,
            'error': error, 'automaticWriteRetries': 0, 'conditions': full.describe(rows),
            'policyCleanupConfirmed': bool(self.state.get('mutations', {}).get('cleanup', {}).get('receipt'))}
        self.public_file('STATUS-' + self.execution + '.json', acceptance.json_bytes(report))
        files = sorted(p for p in self.public.rglob('*') if p.is_file())
        self.public_file('MANIFEST-' + self.execution + '.sha256', ''.join(digest(p.read_bytes()) + '  ' + p.relative_to(self.public).as_posix() + '\n' for p in files).encode())
        output = Path('/mnt/c/Users/khcha/Downloads') / ('EAL_matched_full_round' + str(self.repeat) + '_' + self.execution + '.zip')
        with zipfile.ZipFile(output, 'x', zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(self.public.rglob('*')):
                if path.is_file(): archive.write(path, self.campaign.name + '/' + self.public.name + '/' + path.relative_to(self.public).as_posix())
        print('MATCHED_HTTP_FULL_ROUND=' + report['result'] + '|ROUND=' + str(self.repeat), flush=True)
        print('MEASURED=' + json.dumps(report['observedMeasured']), flush=True)
        print('ZIP_READY=' + str(output), flush=True); print('ZIP_SHA256=' + digest(output.read_bytes()), flush=True)
        if error: print('ERROR=' + error, flush=True)
        return report['result'] == 'PASS'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--activation-report', type=Path, required=True); parser.add_argument('--activation-sha256', required=True)
    parser.add_argument('--baseline-report', type=Path, required=True); parser.add_argument('--baseline-image', required=True)
    parser.add_argument('--pilot-archive', type=Path, required=True)
    parser.add_argument('--round', type=int, choices=range(1, 6), help='Run one round; default runs remaining rounds sequentially')
    parser.add_argument('--status', action='store_true', help='Archive preserved evidence only; no Docker, HTTP or signing')
    args = parser.parse_args()
    repeats = [args.round] if args.round else range(1, 6)
    first = Round(args, repeats[0])
    print('CAMPAIGN_DIR=' + str(first.campaign), flush=True)
    print('PLAN=5_ROUNDS|MEASURED_PER_BACKEND=4500|WARMUPS_PER_BACKEND=240|NO_AUTOMATIC_WRITE_RETRIES', flush=True)
    # Same lock as the pilot plus the SQL image preparation lock. Both are local
    # process locks; no ledger lock or infrastructure configuration is changed.
    with (first.client_private / 'matched-http-exclusive.lock').open('a') as lock, (first.client_private / 'sqlite-baseline-exclusive.lock').open('a') as sql_lock:
        try:
            for stream in (lock, sql_lock): fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise preparation.PreparationError('ANOTHER_MATCHED_HTTP_OR_SQL_PREPARATION_IS_ACTIVE')
        for repeat in repeats:
            run = first if repeat == repeats[0] else Round(args, repeat)
            error = None
            try:
                if not args.status and not run.state['complete']:
                    run.preflight_full(args.pilot_archive); run.setup_full(); run.measure_full(); run.finish_full()
                elif run.state['complete']:
                    require(read_json(run.public / 'ROUND.json')['result'] == 'PASS', 'SEALED_ROUND_REPORT_REQUIRED')
                    print('ROUND=' + str(repeat) + '|REUSED=YES|NEW_HTTP_BUSINESS_POSTS=0', flush=True)
            except KeyboardInterrupt: error = 'INTERRUPTED_NO_AUTOMATIC_RETRY'
            except Exception as failure:
                error = str(failure) if isinstance(failure, preparation.PreparationError) else type(failure).__name__
            finally:
                run.stop_telemetry()
                if hasattr(run, 'engine') and run.state.get('sqlContainer'):
                    try: run.engine.call('POST', '/containers/' + run.state['sqlContainer'] + '/stop?t=10')
                    except Exception: error = error or 'OWNED_SQL_STOP_REQUIRES_REVIEW'
                if hasattr(run, 'engine'): run.capture_logs()
            if not run.archive_full(error) and not args.status: return 1
        if not args.status and not args.round:
            rows = []
            for repeat in range(1, 6):
                folder = first.campaign / ('round-' + str(repeat).zfill(2))
                more, unsealed = full.BatchStore(folder, None).inspect()
                require(not unsealed and read_json(folder / 'ROUND.json')['result'] == 'PASS', 'ALL_FIVE_SEALED_ROUNDS_REQUIRED')
                rows.extend(more)
            report = {'schema': full.SCHEMA, 'result': 'CAPTURE_COMPLETE_PENDING_ARCHIVE_REVIEW', 'measuredPerBackend': 4500,
                'warmupsPerBackend': 240, 'perRoundConditions': full.describe(rows), 'acrossRoundSummaries': full.across_rounds(rows),
                'failuresIncludingWarmups': sum(not r['passed'] for r in rows), 'noIndependentRequestConfidenceIntervals': True,
                'planSHA256': first.state['planSHA256'], 'baselineSHA256': first.state['baselineSHA256'],
                'nextAction': 'INDEPENDENT_RAW_ARCHIVE_REVIEW_BEFORE_PAPER_RESULTS'}
            path = first.campaign / 'CAMPAIGN.json'
            if path.exists(): require(read_json(path) == report, 'CAMPAIGN_REPORT_CHANGED')
            else: preparation.write_private(path, acceptance.json_bytes(report))
            # Include the small overall summary in its own deliverable as well
            # as the five separately saved round archives.
            output = Path('/mnt/c/Users/khcha/Downloads') / ('EAL_matched_full_summary_' + first.execution + '.zip')
            with zipfile.ZipFile(output, 'x', zipfile.ZIP_DEFLATED) as archive:
                archive.write(path, first.name + '/CAMPAIGN.json')
                archive.writestr(first.name + '/PLAN.json', http.canonical(first.plan))
            print('MATCHED_HTTP_FULL=CAPTURE_COMPLETE_PENDING_ARCHIVE_REVIEW|MEASURED=9000|FAILURES=' + str(report['failuresIncludingWarmups']), flush=True)
            print('SUMMARY_ZIP=' + str(output), flush=True)
    return 0


if __name__ == '__main__':
    try: sys.exit(main())
    except preparation.PreparationError as error:
        print('ERROR=' + str(error), file=sys.stderr); sys.exit(1)
