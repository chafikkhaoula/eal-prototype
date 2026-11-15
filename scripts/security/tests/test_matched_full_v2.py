"""Full-run protocol and crash boundaries; fixtures are not Fabric benchmarks."""
import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts.experiments import matched_full_v2 as full
from scripts.experiments import collect_host_telemetry_v2 as telemetry
from scripts.security import run_matched_full_v2 as operator
from scripts.security.tests import test_matched_http_v2 as http_fixture


def item(index=0, clients=1):
    return {'index': index, 'clients': clients, 'outcome': 'granted', 'repeat': 1, 'warmup': False,
        'order': ['fabric', 'sql'], 'envelopes': [{'actorId': 'requester', 'payload': {'body': json.dumps({
            'actorId': 'requester', 'requestId': 'request-' + str(n)}), 'signature': 'fixture'}} for n in range(clients)]}


class JournalControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        def publish(name, raw):
            path = self.root / name
            with path.open('xb') as stream: stream.write(raw)
        self.store = full.BatchStore(self.root, publish)

    def responses(self, envelopes):
        return [{'elapsedNs': 123456789, 'httpStatus': 200, 'requestSHA256': full.http.digest(full.http.canonical(e['payload'])),
            'body': {'receipt': {'id': full.acceptance.observed_receipt_id(e['payload']), 'decision': 'GRANTED', 'txTimestamp': 'fixture-time'}}}
            for e in envelopes]

    def test_full_schedule_counts_and_first_arm_balance_within_every_condition_round(self):
        plan = full.plan(); full.validate_plan(plan)
        self.assertEqual(plan, full.plan())
        measured, warmups = 0, 0
        condition_orders = []
        for repeat in plan['rounds']:
            condition_orders.append([(c['outcome'], c['clients']) for c in repeat['conditions']])
            self.assertEqual(len(condition_orders[-1]), 9)
            indexes = []
            for condition in repeat['conditions']:
                batches = condition['batches']; clients = condition['clients']
                measured += sum(not b['warmup'] for b in batches) * clients
                warmups += sum(b['warmup'] for b in batches) * clients
                first = [b['order'][0] for b in batches if not b['warmup']]
                self.assertEqual(first.count('fabric'), first.count('sql'))
                indexes.extend(b['index'] for b in batches)
            self.assertEqual(indexes, list(range(399)))
        self.assertEqual((measured, warmups), (4500, 240))
        self.assertEqual(len({tuple(r) for r in condition_orders}), 5)
        changed = copy.deepcopy(plan); changed['rounds'][0]['conditions'][0]['batches'][1]['order'].reverse()
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'PLAN_CHANGED'): full.validate_plan(changed)

    def test_success_seals_original_nanosecond_timings_and_detects_evidence_change(self):
        calls = []
        def sender(backend, envelopes): calls.append(backend); return self.responses(envelopes)
        rows = self.store.execute(item(clients=5), sender, lambda *args: None)
        self.assertEqual(calls, ['fabric', 'sql']); self.assertEqual(len(rows), 10)
        self.assertTrue(all(r['elapsedNs'] == 123456789 and r['passed'] for r in rows))
        self.assertEqual(self.store.inspect(), (rows, []))
        path = self.root / 'batches/0000/fabric-responses.json'; path.write_text('[]')
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'SEALED_BATCH_EVIDENCE_CHANGED'): self.store.inspect()

    def test_failure_keeps_status_body_timer_and_never_sends_second_arm(self):
        calls = []
        def sender(backend, envelopes):
            calls.append(backend)
            return [{'httpStatus': 503, 'rawText': 'controlled backend error', 'elapsedNs': 4321,
                'requestSHA256': full.http.digest(full.http.canonical(envelopes[0]['payload']))}]
        def validate(*args): full.require(False, 'EXPECTED_COMMITTED_MEASURED_RESPONSE')
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'MEASUREMENT_FAILURE'):
            self.store.execute(item(), sender, validate)
        self.assertEqual(calls, ['fabric'])
        saved = full.acceptance.read_json(self.root / 'batches/0000/fabric-responses.json')[0]
        self.assertEqual((saved['httpStatus'], saved['rawText'], saved['elapsedNs']), (503, 'controlled backend error', 4321))
        rows, unsealed = self.store.inspect()
        self.assertEqual(unsealed, ['0000']); self.assertFalse(rows[0]['passed'])
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'NO_AUTOMATIC_RESEND'):
            self.store.execute(item(), sender, validate)
        self.assertEqual(calls, ['fabric'])

    def test_cut_between_arms_preserves_first_result_and_never_resubmits_unknown_second_arm(self):
        calls = []
        def sender(backend, envelopes):
            calls.append(backend)
            if backend == 'sql': raise KeyboardInterrupt
            return self.responses(envelopes)
        with self.assertRaises(KeyboardInterrupt): self.store.execute(item(), sender, lambda *args: None)
        self.assertTrue((self.root / 'batches/0000/sql-armed.json').exists())
        self.assertFalse((self.root / 'batches/0000/sql-responses.json').exists())
        self.assertEqual(len(self.store.inspect()[0]), 1)
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'NO_AUTOMATIC_RESEND'):
            full.BatchStore(self.root, self.store.publish).execute(item(), sender, lambda *args: None)
        self.assertEqual(calls, ['fabric', 'sql'])

    def test_paired_projection_and_wire_changes_are_rejected(self):
        response = self.responses(item()['envelopes'])[0]
        other = copy.deepcopy(response); other['requestSHA256'] = 'changed'
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'WIRE_REQUESTS_DIFFER'): full.projection_pair(response, other)
        other = copy.deepcopy(response); other['body']['receipt']['decision'] = 'DENIED'
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'PROJECTIONS_DIFFER'): full.projection_pair(response, other)

    def test_round_summaries_do_not_pool_requests_or_warmups_into_fake_replicates(self):
        rows = []
        for repeat in range(1, 6):
            rows.extend({'backend': 'fabric', 'outcome': 'granted', 'clients': 1, 'repeat': repeat,
                'elapsedNs': repeat * 1000000, 'passed': True, 'warmup': False} for _ in range(100))
            rows.append({**rows[-1], 'warmup': True, 'elapsedNs': 10000000000})
        result = full.across_rounds(rows)[0]
        self.assertEqual(result['rounds'], 5); self.assertEqual(result['measuredAttempts'], 500)
        self.assertEqual(result['medianMsAcrossRounds'], {'minimum': 1, 'maximum': 5, 'median': 3})

    def test_partial_round_stops_before_any_docker_or_http_probe(self):
        run = object.__new__(operator.Round); run.state = {'started': True}; run.expected_before = Mock()
        with patch.object(operator.subprocess, 'run') as process:
            with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'STARTED_INCOMPLETE'):
                run.preflight_full(Path('unused'))
            process.assert_not_called(); run.expected_before.assert_not_called()

    def test_baseline_image_library_sources_and_completed_private_owner_are_bound(self):
        baseline = operator.baseline
        pins = {f: operator.digest((operator.ROOT / 'scripts/experiments' / f).read_bytes()) for f in baseline.FILES}
        pins['prepare_sqlite_baseline_v2.py'] = operator.digest(Path(baseline.__file__).read_bytes())
        act = 'a' * 64; image = 'sha256:' + 'b' * 64
        value = {'schema': 'EAL_CORRECTED_SQLITE_BASELINE_V1', 'result': 'READY', 'activationSHA256': act,
            'previousPilotSHA256': baseline.PILOT_SHA256, 'image': {'id': image}, 'sourcePins': pins,
            'libraryBuild': {'version': operator.sqlite_runtime.VERSION, 'sourceId': operator.sqlite_runtime.SOURCE_ID,
                'librarySHA256': full.LIBRARY_SHA256, 'sqlite3cSHA3_256': operator.sqlite_runtime.C_SHA3_256},
            'compatibility': {'result': 'PASS', 'replayedAccessProjections': 138, 'runtime': {'librarySHA256': full.LIBRARY_SHA256}},
            'newFabricTransactions': 0, 'newHTTPBusinessPosts': 0, 'performanceSamples': 0}
        owner = operator.digest(json.dumps({'activation': act, 'library': full.LIBRARY_SHA256, 'sources': pins}, sort_keys=True).encode())
        folder = self.root / ('sqlite-baseline-3541-' + full.LIBRARY_SHA256[:12] + '-' + act[:8]); folder.mkdir()
        state_path = folder / 'state.json'; state_path.write_text(json.dumps({'complete': True, 'image': image, 'owner': owner}))
        report = self.root / 'BASELINE.json'; report.write_text(json.dumps(value))
        self.assertEqual(operator.verify_baseline(report, image, act, self.root), value)
        for changed in ('image', 'sources', 'library', 'private'):
            with self.subTest(changed=changed):
                v = copy.deepcopy(value)
                if changed == 'image': v['image']['id'] = 'other'
                if changed == 'sources': v['sourcePins']['sql_reference_v2.py'] = 'changed'
                if changed == 'library': v['libraryBuild']['librarySHA256'] = 'changed'
                if changed == 'private': state_path.write_text(json.dumps({'complete': False, 'image': image, 'owner': owner}))
                report.write_text(json.dumps(v))
                with self.assertRaises(full.acceptance.preparation.PreparationError): operator.verify_baseline(report, image, act, self.root)

    def test_proc_sampler_records_counters_and_missing_optional_files_without_mutation(self):
        proc = self.root / 'proc'; proc.mkdir(); (proc / 'stat').write_text('cpu 1 2 3 4 5\n')
        result = telemetry.host_sample(proc)
        self.assertEqual(result['stat'], 'cpu 1 2 3 4 5\n')
        self.assertEqual(result['pressure/io'], {'error': 'FileNotFoundError'})
        self.assertNotIn('sqlite3', telemetry.SQL_FILES); self.assertNotIn('PRAGMA', telemetry.SQL_FILES)
        self.assertEqual(list(proc.iterdir()), [proc / 'stat'])


class RealHTTPJournalControl(unittest.TestCase):
    def test_signed_tcp_responses_are_preserved_and_reopened_without_resend(self):
        # Both fixture arms use the same real SQLite HTTP service. This checks
        # the transport/evidence boundary, not Fabric speed or correctness.
        fixture = http_fixture.HTTPReferenceTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        root = fixture.fixture.root / 'full-evidence'; root.mkdir()
        def publish(name, raw):
            with (root / name).open('xb') as stream: stream.write(raw)
        store = full.BatchStore(root, publish)
        value = item(clients=5)
        value['envelopes'] = [{'actorId': 'requester', 'payload': fixture.sign()} for _ in range(5)]
        calls = []
        def sender(backend, envelopes):
            calls.append(backend); return full.http.batch(fixture.base, envelopes, fixture.tokens)
        def validator(envelope, response, backend):
            self.assertEqual(response['httpStatus'], 200, response)
            self.assertEqual(response['body']['receipt'], fixture.fixture.db.receipt(response['body']['receiptId']))
        rows = store.execute(value, sender, validator)
        self.assertTrue(all(r['passed'] and r['elapsedNs'] > 0 for r in rows))
        self.assertEqual(len(rows), 10)
        self.assertEqual(full.BatchStore(root, publish).inspect(), (rows, []))
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'NO_AUTOMATIC_RESEND'):
            store.execute(value, sender, validator)
        self.assertEqual(calls, ['fabric', 'sql'])


class RoundExportControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        run = self.run = object.__new__(operator.Round)
        run.public = self.root; run.path = self.root / 'journal.json'; run.repeat = 1
        run.secrets = []; run.policy = {'version': 66, 'enabled': True}; run.patient = 'fixture-patient'
        run.stop_telemetry = Mock(); run.refresh = Mock(); run.telemetry = SimpleNamespace(returncode=0)
        source = [{'id': 'publication', 'docType': 'PublishReceipt'}, {'id': 'setup', 'docType': 'ConsentReceipt'}]
        (self.root / 'SQL-SEED.json').write_text(json.dumps({'receipts': source}))
        run.state = {'mutations': {'setup': {'receipt': {'policyHash': 'fixture-hash', 'policySnapshotJSON': 'fixture-snapshot'}}}}
        rows = []
        for condition in full.plan()['rounds'][0]['conditions']:
            for batch in condition['batches']:
                rows.extend({'backend': b, 'repeat': 1, 'clients': condition['clients'], 'outcome': condition['outcome'],
                    'batch': batch['index'], 'index': index, 'firstBackend': batch['order'][0], 'httpStatus': 200,
                    'warmup': batch['warmup'], 'passed': True, 'elapsedNs': 1000} for b in ('fabric', 'sql') for index in range(condition['clients']))
        run.store = SimpleNamespace(inspect=Mock(return_value=(rows, [])))
        folder = self.root / 'batches/0000'; folder.mkdir(parents=True)
        observed = [{'id': 'access-' + str(i), 'docType': 'AccessReceipt', 'decision': 'GRANTED'} for i in range(948)]
        for backend in ('fabric', 'sql'):
            (folder / (backend + '-responses.json')).write_text(json.dumps([{'body': {'receipt': r}} for r in observed]))
        self.after = source + observed
        cleanup = {'id': 'cleanup', 'docType': 'ConsentReceipt', 'policyVersion': '67',
            'policySnapshotJSON': json.dumps({'version': 67, 'enabled': False})}
        run.mutate = Mock(return_value=cleanup)
        timelines = [self.after, self.after + [cleanup]]
        def timeline(label):
            value = timelines.pop(0)
            (self.root / ('fabric-timeline-' + label + '.json')).write_bytes(full.acceptance.json_bytes(value))
            return value
        run.timeline = Mock(side_effect=timeline)
        run.raw_get = Mock(side_effect=[{'policy': run.policy}, {'policy': {'version': 67, 'enabled': False}}])
        run.probe = Mock(return_value={'fixture': True}); run.sql_name = 'fixture-sql'
        self.exported = {'receipts': self.after, 'currentPolicies': [run.policy], 'policyHistory': [{} for _ in range(66)],
            'consumedNonces': len(self.after) - 1, 'sqliteVersion': operator.sqlite_runtime.VERSION}
        def call(step, args, **kwargs):
            if step == 'sql-final-export': return json.dumps(self.exported)
            if step == 'copy-sql-consistent-snapshot': (self.root / 'SQL-SNAPSHOT.sqlite').write_bytes(b'fixture only')
            return ''
        run.calls = SimpleNamespace(run=Mock(side_effect=call))
        run.originals = {role: {'Id': role, 'Image': role + '-image', 'Config': {}, 'HostConfig': {},
            'Mounts': [], 'State': {'Running': True}} for role in ('api', 'ui')}
        run.engine = SimpleNamespace(inspect=lambda name: run.originals[name.removeprefix('eal-')])
        (self.root / 'TELEMETRY.jsonl').write_text(json.dumps({'kind': 'sample', 'docker': {'exitCode': 0}}) + '\n'
            + json.dumps({'kind': 'stopped', 'samples': 1}) + '\n')

    def test_finish_checks_both_histories_snapshot_and_disabled_cleanup_before_sealing(self):
        self.run.finish_full()
        report = operator.read_json(self.root / 'ROUND.json')
        self.assertEqual(report['result'], 'PASS'); self.assertEqual(report['measuredPerBackend'], 900)
        self.assertEqual(report['finalPolicyVersion'], '67'); self.assertFalse(report['finalPolicyEnabled'])
        self.assertEqual(report['historyReceiptsAfterCleanup'], len(self.after) + 1)
        self.assertTrue(self.run.state['complete'])
        self.assertEqual(self.run.state['roundReportSHA256'], operator.digest((self.root / 'ROUND.json').read_bytes()))

    def test_extra_fabric_receipt_stops_before_cleanup_or_pass_report(self):
        self.run.timeline.side_effect = [self.after + [{'id': 'unrelated-writer'}]]
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'EXACT_FABRIC_ROUND_HISTORY'):
            self.run.finish_full()
        self.run.mutate.assert_not_called(); self.assertFalse((self.root / 'ROUND.json').exists())

    def test_sql_nonce_count_failure_cannot_be_hidden_by_successful_http_samples(self):
        self.exported['consumedNonces'] -= 1
        with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'EXACT_SQL_ROUND_HISTORY'):
            self.run.finish_full()
        self.run.mutate.assert_not_called(); self.assertFalse((self.root / 'ROUND.json').exists())

    def test_duplicate_or_mislabelled_samples_never_satisfy_full_round_count(self):
        rows = self.run.store.inspect()[0]
        full.validate_round_rows(rows, 1)
        for bad in (rows[:-1] + [rows[0]], [{**rows[0], 'firstBackend': 'wrong'}] + rows[1:]):
            with self.assertRaisesRegex(full.acceptance.preparation.PreparationError, 'ROUND_OBSERVATIONS'):
                full.validate_round_rows(bad, 1)


if __name__ == '__main__': unittest.main()
