"""Frozen matched HTTP schedule and bounded, durable microbatch evidence.

This module never retries a write. Evidence is stored once per microbatch,
not by rewriting an ever-growing private response journal.
"""
import json
from pathlib import Path
import random

from scripts.experiments import matched_http_v2 as http
from scripts.experiments.sql_reference_v2 import projection
from scripts.security import accept_signed_workflows_v2 as acceptance

SCHEMA = 'EAL_MATCHED_HTTP_FULL_V1'
ROUNDS, ITERATIONS, CLIENTS = 5, 100, (1, 5, 10)
LIBRARY_SHA256 = '1655dfc0c58af6576b1d7deb0df5766f60cc5ab5b7cb793e4c222a2dae9ff035'
require = acceptance.require


def plan():
    rng = random.Random('EAL_MATCHED_HTTP_FULL_V1_20261115')
    rounds = []
    for repeat in range(1, ROUNDS + 1):
        conditions = [(o[0], c) for o in http.OUTCOMES for c in CLIENTS]
        rng.shuffle(conditions)
        schedule = []
        serial = 0
        for outcome, clients in conditions:
            waves = ITERATIONS // clients
            first = ['fabric'] * (waves // 2) + ['sql'] * (waves // 2)
            rng.shuffle(first)
            warmup_first = rng.choice(('fabric', 'sql'))
            batches = []
            for wave, backend in enumerate([warmup_first] + first):
                batches.append({'index': serial, 'warmup': wave == 0,
                    'order': [backend, 'sql' if backend == 'fabric' else 'fabric']})
                serial += 1
            schedule.append({'outcome': outcome, 'clients': clients, 'batches': batches})
        rounds.append({'repeat': repeat, 'conditions': schedule})
    return {'schema': SCHEMA, 'rounds': rounds, 'measuredPerConditionPerRoundPerBackend': ITERATIONS,
        'measuredPerBackend': 4500, 'warmupsPerBackend': 240,
        'additionalFabricConsentMutations': 10, 'maximumAccessHTTPPosts': 9480,
        'maximumNewFabricTransactions': 4750, 'newPublications': 0,
        'sqliteLibrarySHA256': LIBRARY_SHA256,
        'boundary': 'Fresh HTTP/1.1 TCP connection through complete body read and JSON parse; committed receipt required',
        'excluded': ['signing', 'login and token refresh', 'setup and history seeding', 'semantic validation', 'evidence writes'],
        'arrivalModel': 'Closed-loop synchronized microbatches; no replacement requests or automatic write retries',
        'pairing': 'Identical signed JSON bytes; sequential arms; exact half of measured microbatches per condition/round start with each backend',
        'repetitionUnit': 'Operational round on the same growing synthetic patient history and shared WSL host',
        'analysis': 'Per-round medians and interpolated P95, failures retained; five round summaries, no independent-request confidence intervals',
        'interruption': 'Reuse sealed whole rounds only. Any started incomplete round requires review; never resend its intents.',
        'telemetry': 'WSL proc counters every 2 s; selected Docker stats and SQL file sizes every 15 s; no timed SQL checkpoint probes',
        'limitations': ['Single host and synthetic patient; no clinical generalization',
            'Centralized SQL and replicated Fabric have different custody and resource costs',
            'Fabric, HAPI and IPFS remain running during both arms',
            'This measures access-decision receipt acknowledgement, not clinical file retrieval',
            'Performance receipt/export checking is separate from native-block security verification',
            'Earlier SQLite 3.46 pilot is excluded from these measurements']}


def validate_plan(value):
    require(value == plan(), 'FROZEN_FULL_PLAN_CHANGED')
    for repeat in value['rounds']:
        for condition in repeat['conditions']:
            measured = [r for r in condition['batches'] if not r['warmup']]
            require(len(measured) * condition['clients'] == ITERATIONS
                and sum(r['order'][0] == 'fabric' for r in measured) * 2 == len(measured),
                'MEASURED_ORDER_OR_COUNT_NOT_BALANCED')


def projection_pair(left, right):
    require(left['requestSHA256'] == right['requestSHA256'], 'PAIRED_WIRE_REQUESTS_DIFFER')
    a, b = projection(left['body']['receipt']), projection(right['body']['receipt'])
    a.pop('txTimestamp'); b.pop('txTimestamp')
    require(a == b, 'PAIRED_RECEIPT_PROJECTIONS_DIFFER')


def validate_round_rows(rows, repeat):
    expected = {}
    for condition in plan()['rounds'][repeat - 1]['conditions']:
        for batch in condition['batches']:
            for backend in ('fabric', 'sql'):
                for index in range(condition['clients']):
                    expected[(batch['index'], index, backend)] = (condition['outcome'], condition['clients'],
                        repeat, batch['warmup'], batch['order'][0])
    seen = set()
    for row in rows:
        key = (row['batch'], row['index'], row['backend'])
        value = tuple(row[k] for k in ('outcome', 'clients', 'repeat', 'warmup', 'firstBackend'))
        require(key not in seen and expected.get(key) == value and row['passed'] is True
            and row['httpStatus'] == 200 and type(row['elapsedNs']) is int and row['elapsedNs'] > 0,
            'ROUND_OBSERVATIONS_DIFFER_FROM_FROZEN_PLAN')
        seen.add(key)
    require(seen == set(expected), 'EXACT_ROUND_OBSERVATION_SET_REQUIRED')


class BatchStore:
    """An armed-but-unobserved request is never sent a second time."""
    def __init__(self, root, publish):
        self.root, self.publish = Path(root), publish

    def put(self, name, value):
        self.publish(name, http.canonical(value))

    def execute(self, item, sender, validator):
        prefix = 'batches/' + str(item['index']).zfill(4)
        folder = self.root / prefix
        require(not folder.exists(), 'PRESERVED_BATCH_NO_AUTOMATIC_RESEND_USE_STATUS')
        folder.mkdir(mode=0o700, parents=True)
        self.put(prefix + '/intent.json', item)
        responses, rows = {}, []
        for backend in item['order']:
            self.put(prefix + '/' + backend + '-armed.json', {'intentSHA256': http.digest(http.canonical(item)),
                'backend': backend, 'at': acceptance.utcnow().isoformat()})
            values = sender(backend, item['envelopes'])
            # Persist raw HTTP evidence before validating it. A failure is kept.
            self.put(prefix + '/' + backend + '-responses.json', values)
            require(len(values) == item['clients'], 'INCOMPLETE_HTTP_MICROBATCH')
            responses[backend] = values
            for index, (envelope, response) in enumerate(zip(item['envelopes'], values)):
                passed, error = True, None
                try:
                    validator(envelope, response, backend)
                    require(type(response['elapsedNs']) is int and response['elapsedNs'] > 0
                        and response['requestSHA256'] == http.digest(http.canonical(envelope['payload'])), 'INVALID_REQUEST_TIMER_OR_WIRE_DIGEST')
                except (acceptance.preparation.PreparationError, ValueError, KeyError, TypeError) as failure:
                    passed = False
                    error = str(failure) if isinstance(failure, acceptance.preparation.PreparationError) else type(failure).__name__
                rows.append({'batch': item['index'], 'index': index, 'backend': backend,
                    'outcome': item['outcome'], 'clients': item['clients'], 'repeat': item['repeat'],
                    'warmup': item['warmup'], 'firstBackend': item['order'][0],
                    'elapsedNs': response.get('elapsedNs'), 'httpStatus': response.get('httpStatus'),
                    'requestSHA256': response.get('requestSHA256'),
                    'receiptId': acceptance.observed_receipt_id(envelope['payload']), 'passed': passed, 'error': error})
            self.put(prefix + '/' + backend + '-validation.json', [r for r in rows if r['backend'] == backend])
            require(all(r['passed'] for r in rows), 'PRESERVED_MEASUREMENT_FAILURE_NO_AUTOMATIC_RETRY')
        for left, right in zip(responses['fabric'], responses['sql']): projection_pair(left, right)
        self.put(prefix + '/seal.json', {'files': {p.name: http.digest(p.read_bytes())
            for p in sorted(folder.iterdir()) if p.is_file()}, 'rows': len(rows), 'result': 'PASS'})
        return rows

    def inspect(self):
        rows, unsealed = [], []
        for folder in sorted((self.root / 'batches').glob('*')):
            seal = folder / 'seal.json'
            if seal.exists():
                value = acceptance.read_json(seal)
                require(value.get('result') == 'PASS' and set(value['files']) == {p.name for p in folder.iterdir() if p.is_file()} - {'seal.json'}
                    and all(http.digest((folder / n).read_bytes()) == s for n, s in value['files'].items()), 'SEALED_BATCH_EVIDENCE_CHANGED')
            else: unsealed.append(folder.name)
            for backend in ('fabric', 'sql'):
                path = folder / (backend + '-validation.json')
                if path.exists(): rows.extend(acceptance.read_json(path))
        return rows, unsealed


def describe(rows):
    result = http.summarize(rows)
    for row in result:
        row['p95Method'] = 'Linear interpolation of successful attempts in this operational round; failures reported separately'
    return result


def across_rounds(rows):
    groups = {}
    for row in describe(rows): groups.setdefault((row['backend'], row['outcome'], row['clients']), []).append(row)
    output = []
    for key, values in sorted(groups.items()):
        record = dict(zip(('backend', 'outcome', 'clients'), key))
        record.update(rounds=len(values), measuredAttempts=sum(r['attempts'] for r in values), failures=sum(r['failures'] for r in values))
        for name in ('medianMs', 'p95Ms'):
            points = sorted(r[name] for r in values if r[name] is not None)
            n = len(points)
            record[name + 'AcrossRounds'] = {'minimum': points[0] if n else None, 'maximum': points[-1] if n else None,
                'median': points[n // 2] if n % 2 else (points[n // 2 - 1] + points[n // 2]) / 2 if n else None}
        output.append(record)
    return output
