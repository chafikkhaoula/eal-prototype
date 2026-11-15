"""Real TCP/HTTP + SQLite controls; no live Fabric measurements in this suite."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from scripts.experiments import matched_http_v2 as measured
from scripts.experiments.seed_sql_http_v2 import seed
from scripts.experiments.sql_http_reference_v2 import NATIVE_FILES
from scripts.experiments.sql_reference_v2 import SQLReference, projection, sha
from scripts.security import run_matched_http_v2 as operator
from scripts.security.tests import test_sql_reference_v2 as fixtures

REPO = Path(__file__).resolve().parents[3]
API = Path(os.environ.get('EAL_TEST_API_SOURCE', REPO/'services/api')).resolve()
WORKER = r'''
import json,os
from pathlib import Path
from datetime import datetime,timezone
import uvicorn
from scripts.experiments.sql_reference_v2 import SQLReference
from scripts.experiments.sql_http_reference_v2 import create_application
db=SQLReference(Path(os.environ['EAL_TEST_DB']),Path(os.environ['EAL_ACTOR_REGISTRY_PATH']).read_bytes(),os.environ['PROFILE_VERSION'],lambda:datetime.now(timezone.utc).isoformat())
app=create_application(db,os.environ['EAL_TEST_API'],json.loads(os.environ['EAL_TEST_SOURCES']),{'registrySHA256':db.registry_hash,'profileVersion':db.profile})
uvicorn.run(app,fd=int(os.environ['EAL_TEST_FD']),log_level='error',access_log=False)
'''


class HTTPReferenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.SQLReferenceTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        f = self.fixture; now = datetime.now(timezone.utc)
        f.time = now.isoformat()
        self.issued = (now - timedelta(seconds=30)).isoformat(); self.expiry = (now+timedelta(minutes=3)).isoformat()
        policy = f.policy(validFrom=(now-timedelta(hours=1)).isoformat(), validUntil=(now+timedelta(days=1)).isoformat())
        f.db.submit(self.sign('CONSENT_UPSERT', policy, 'manager'), 'manager', 'CONSENT_UPSERT')
        registry = f.root/'actors.json'; registry.write_bytes(f.registry)
        def b64(value): return fixtures.base64.urlsafe_b64encode(value).decode().rstrip('=')
        password = 'fixture-only-password'; salt = b'fixture-only-salt'
        password_hash = 'pbkdf2_sha256$600000$'+b64(salt)+'$'+b64(hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000))
        roles = {r['actorId']:r['role'] for r in json.loads(f.registry)['actors']}
        users = f.root/'users.json'; users.write_text(json.dumps({'users':[{'username':a,'actorId':a,'role':role,
            'enabled':True,'passwordHash':password_hash} for a,role in roles.items()]}))
        self.sources = {name:sha((API/name).read_bytes()) for name in NATIVE_FILES}
        self.socket = socket.socket(); self.socket.bind(('127.0.0.1',0)); self.socket.listen(128)
        self.base = 'http://127.0.0.1:'+str(self.socket.getsockname()[1])
        env = {**os.environ, 'PYTHONPATH':str(API)+os.pathsep+str(REPO), 'EAL_TEST_API':str(API), 'EAL_TEST_DB':str(f.path),
            'EAL_TEST_SOURCES':json.dumps(self.sources), 'EAL_TEST_FD':str(self.socket.fileno()),
            'EAL_AUTH_SECRET':'fixture-auth-secret-exceeding-32-bytes', 'EAL_AUTH_USERS_PATH':str(users),
            'EAL_ACTOR_REGISTRY_PATH':str(registry), 'PROFILE_VERSION':f.profile}
        self.log = (f.root/'server.log').open('wb'); self.addCleanup(self.log.close)
        self.process = subprocess.Popen([sys.executable,'-c',WORKER],env=env,pass_fds=(self.socket.fileno(),),stdout=self.log,stderr=subprocess.STDOUT)
        self.addCleanup(self.stop)
        for _ in range(100):
            if self.process.poll() is not None: self.fail((f.root/'server.log').read_text())
            response = measured.request(self.base,'GET','/health',timeout=.2)
            if response['httpStatus'] == 200: break
            time.sleep(.05)
        else: self.fail('Real HTTP service did not become ready')
        self.tokens = {}
        for actor in ('requester','other','manager'):
            result = measured.request(self.base,'POST','/auth/login',{'username':actor,'password':password})
            self.assertEqual(result['httpStatus'],200,result)
            self.tokens[actor] = result['body']['token']

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=5)
        self.socket.close()

    def sign(self, operation='ACCESS_EVALUATE', parameters=None, actor='requester', **extra):
        return self.fixture.sign(operation, parameters or {'publishReceiptId':'pub-1','targetPart':'bundle','purpose':'treatment'},
            actor, issuedAt=self.issued, expiresAt=self.expiry, **extra)

    def send(self, envelope, actor='requester'):
        return measured.request(self.base,'POST','/access-request',envelope,self.tokens[actor])

    def test_grant_and_two_denials_return_committed_durable_sql_evidence(self):
        for actor,purpose,decision,reason in [('requester','treatment','GRANTED','Allowed by policy'),
            ('other','treatment','DENIED','Requesting organization not allowed'),('requester','emergency','DENIED','Purpose not allowed')]:
            with self.subTest(actor=actor,purpose=purpose):
                envelope = self.sign(parameters={'publishReceiptId':'pub-1','targetPart':'bundle','purpose':purpose},actor=actor)
                response = self.send(envelope,actor); self.assertEqual(response['httpStatus'],200,response)
                self.assertGreater(response['elapsedNs'],0); row = response['body']['receipt']
                self.assertEqual((row['decision'],row['reason']),(decision,reason))
                self.assertEqual(row,self.fixture.db.receipt(row['id']))
                self.assertEqual(row['signedRequestJSON'],envelope['body']); self.assertNotIn('txId',row)
                self.assertEqual(row['storageBackend'],'EAL_SQL_REFERENCE_V1')
        self.stop()
        reopened = SQLReference(self.fixture.path,self.fixture.registry,self.fixture.profile,lambda:self.fixture.time)
        self.assertEqual(len(reopened.export()['receipts']),5)

    def test_auth_signature_session_scope_and_missing_target_fail_without_commit(self):
        before = self.fixture.db.export(); valid = self.sign()
        self.assertEqual(measured.request(self.base,'POST','/access-request',valid)['httpStatus'],401)
        self.assertEqual(self.send(valid,'other')['httpStatus'],403)
        self.assertEqual(self.send({**valid,'body':valid['body'].replace('treatment','emergency')})['httpStatus'],403)
        self.assertEqual(self.send(self.sign(patientPseudoId='outside'))['httpStatus'],403)
        self.assertEqual(self.send(self.sign(parameters={'publishReceiptId':'missing','targetPart':'bundle','purpose':'treatment'}))['httpStatus'],404)
        self.assertEqual(measured.request(self.base,'POST','/consent',self.sign('CONSENT_UPSERT',self.fixture.policy(),'manager'),self.tokens['manager'])['httpStatus'],404)
        self.assertEqual(before,self.fixture.db.export())

    def test_replay_and_concurrent_requests_have_one_committed_nonce_per_intent(self):
        envelope = self.sign()
        with ThreadPoolExecutor(max_workers=10) as pool: replies = list(pool.map(lambda _:self.send(envelope),range(10)))
        self.assertTrue(all(r['httpStatus'] == 200 for r in replies),replies)
        first = replies[0]['body']['receipt']
        self.assertTrue(all(r['body']['receipt'] == first for r in replies))
        self.assertEqual(self.fixture.db.export()['consumedNonces'],2)
        status = measured.request(self.base,'GET','/requests/'+first['id'],token=self.tokens['requester'])
        self.assertEqual(status['body']['receipt'],first)
        self.assertEqual(measured.request(self.base,'GET','/requests/'+first['id'],token=self.tokens['other'])['httpStatus'],403)

    def test_ten_distinct_synchronized_http_clients_preserve_all_durable_receipts(self):
        rows = [{'payload':self.sign(),'actorId':'requester'} for _ in range(10)]
        replies = measured.batch(self.base,rows,self.tokens)
        self.assertEqual(len(replies),10); self.assertTrue(all(r['httpStatus']==200 for r in replies),replies)
        self.assertEqual(len({r['body']['receiptId'] for r in replies}),10)
        self.assertEqual(self.fixture.db.export()['consumedNonces'],11)
        for row,response in zip(rows,replies):self.assertEqual(response['requestSHA256'],sha(measured.canonical(row['payload'])))


class MeasurementControls(unittest.TestCase):
    def test_dockerfile_base_uses_reviewed_tag_even_when_container_config_is_an_image_id(self):
        engine=Mock();engine.image.return_value={'Id':'sha256:reviewed'}
        report={'images':{'api':{'tag':'eal-api:v2-fixture','id':'sha256:reviewed'}}}
        self.assertEqual(operator.verified_base_tag(engine,report),'eal-api:v2-fixture')
        engine.image.assert_called_once_with('eal-api:v2-fixture')
        engine.image.return_value={'Id':'sha256:other'}
        with self.assertRaisesRegex(operator.preparation.PreparationError,'TAG_NO_LONGER_PINNED'):operator.verified_base_tag(engine,report)

    def test_http_500_non_json_preserves_status_body_and_timing_without_retry(self):
        calls=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_POST(self):
                calls.append(self.path); self.send_response(500); self.end_headers(); self.wfile.write(b'controlled failure')
        server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread = threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            row=measured.request('http://127.0.0.1:'+str(server.server_port),'POST','/access-request',{'x':1})
            self.assertEqual(row['httpStatus'],500);self.assertFalse(row['jsonObject']);self.assertEqual(row['rawText'],'controlled failure')
            self.assertGreater(row['elapsedNs'],0);self.assertEqual(calls,['/access-request'])
        finally:server.shutdown();server.server_close();thread.join(timeout=3)

    def test_sql_configuration_shares_only_read_only_identity_and_new_database(self):
        api={'Config':{'Env':['EAL_AUTH_SECRET='+'a'*40,'EAL_AUTH_USERS_PATH=/app/data/identity/users.json',
            'EAL_ACTOR_REGISTRY_PATH=/app/data/identity/actors.json','PROFILE_VERSION=fixture']},
            'Mounts':[{'Destination':'/app/data/identity','Type':'volume','Name':'identity','RW':False},
                      {'Destination':'/fabric/organizations','Type':'bind','Source':'private-msp','RW':False}],
            'HostConfig':{'Memory':1234,'CpuQuota':10000}}
        config=operator.sidecar_configuration(api,'sha256:fixture','owner','fresh-database','seed',{})
        mounts=config['HostConfig']['Mounts']
        self.assertEqual({m['Target'] for m in mounts},{'/sql-data','/app/data/identity'})
        self.assertTrue(next(m['ReadOnly'] for m in mounts if m['Target']=='/app/data/identity'))
        self.assertEqual(config['HostConfig']['PortBindings']['8000/tcp'][0]['HostIp'],'127.0.0.1')
        self.assertEqual(config['HostConfig']['Memory'],1234)

    def test_status_mode_excludes_all_submission_stages(self):
        with tempfile.TemporaryDirectory() as folder:
            run=Mock();run.client_private=Path(folder);run.state={};run.archive.return_value=False
            with patch.object(operator,'Pilot',return_value=run), patch.object(sys,'argv',['pilot','--activation-report','report.json','--activation-sha256','fixture','--status']):
                self.assertEqual(operator.main(),1)
            for name in ('preflight','setup','measure','finish'):getattr(run,name).assert_not_called()
            run.archive.assert_called_once_with(None)
        # The live operator refuses any preserved campaign rather than replaying
        # an unobserved write and making an interrupted pilot look complete.
        run=operator.Pilot.__new__(operator.Pilot);run.state={'started':True}
        with self.assertRaisesRegex(operator.preparation.PreparationError,'NO_AUTOMATIC_RESTART'):run.preflight()

    def test_pilot_accounting_pairs_exact_bytes_and_preserves_an_ambiguous_first_arm(self):
        run=operator.Pilot.__new__(operator.Pilot)
        run.state={'batches':[]};run.rows=[];run.roles={'RequesterA':'a','RequesterB':'b'}
        run.keys={'a':None,'b':None};run.tokens={'a':'fixture','b':'fixture'}
        run.patient='p';run.profile='profile';run.publication={'id':'pub'}
        run.signer=Mock();index=[0]
        def sign(key,actor,op,patient,parameters,profile):
            index[0]+=1
            return {'body':json.dumps({'actorId':actor,'requestId':str(index[0]),'parameters':parameters,
                'expiresAt':(datetime.now(timezone.utc)+timedelta(minutes=4)).isoformat()}),'signature':'fixture'}
        run.signer.sign.side_effect=sign;run.save=Mock();run.event=Mock();run.login=Mock()
        sent=[]
        def batch(base,envelopes,tokens):
            sent.append((base,[measured.canonical(e['payload']) for e in envelopes]))
            return [{'httpStatus':200,'jsonObject':True,'requestSHA256':sha(measured.canonical(e['payload'])),'elapsedNs':123,
                'body':{'status':'committed','receipt':{'id':str(json.loads(e['payload']['body'])['requestId']),'txTimestamp':base}}} for e in envelopes]
        run.validate=Mock()
        with patch.object(measured,'batch',side_effect=batch),patch('builtins.print'):
            run.measure()
        self.assertEqual(len(run.rows),276)
        for backend in operator.BASES:
            self.assertEqual(sum(r['backend']==backend and not r['warmup'] for r in run.rows),90)
            self.assertEqual(sum(r['backend']==backend and r['warmup'] for r in run.rows),48)
        for first,second in zip(sent[::2],sent[1::2]):
            self.assertNotEqual(first[0],second[0]);self.assertEqual(first[1],second[1])
        # Fail a fresh simulated invocation before the opposite backend is sent.
        run.state={'batches':[]};run.rows=[]
        bad={'httpStatus':None,'jsonObject':False,'elapsedNs':44,'requestSHA256':'fixture','transportError':'TimeoutError'}
        run.validate.side_effect=operator.preparation.PreparationError('CONTROLLED_AMBIGUOUS_WRITE')
        with patch.object(measured,'batch',return_value=[bad]) as sender:
            with self.assertRaisesRegex(operator.preparation.PreparationError,'NO_AUTOMATIC_RETRY'):run.measure()
            sender.assert_called_once()
        self.assertEqual(len(run.state['batches']),1);self.assertFalse(run.rows[0]['passed'])

    def test_summary_separates_warmups_failures_and_replications(self):
        rows=[{'backend':'sql','outcome':'granted','clients':1,'repeat':1,'warmup':False,'elapsedNs':n,'passed':p}
              for n,p in [(1000000,True),(3000000,True),(90000000,False)]]
        rows += [{**rows[0],'warmup':True,'elapsedNs':500000000},{**rows[0],'repeat':2,'elapsedNs':7000000}]
        summaries=measured.summarize(rows)
        self.assertEqual(len(summaries),2);self.assertEqual(summaries[0]['medianMs'],2)
        self.assertEqual(summaries[0]['failures'],1);self.assertEqual(summaries[1]['medianMs'],7)
        self.assertEqual(measured.paired_order(0),('fabric','sql'));self.assertEqual(measured.paired_order(1),('sql','fabric'))

    def test_seed_preserves_recorded_history_but_does_not_invent_live_measurements(self):
        f=fixtures.SQLReferenceTests();f.setUp();self.addCleanup(f.doCleanups)
        f.create();f.access(); f.create(version=1,purpose='emergency');f.access('emergency')
        exported=f.db.export(); rows=exported['receipts'][::-1]
        # These source receipts intentionally have SQL-specific provenance:
        # the seed verifies the common projection, never claims Fabric custody.
        copy=seed(f.root/'seed.sqlite',f.registry,f.profile,rows,'p-1',exported['currentPolicies'][0])
        self.assertEqual({r['id']:projection(r) for r in copy.export()['receipts']},{r['id']:projection(r) for r in rows})
        with self.assertRaises(FileExistsError):seed(f.root/'seed.sqlite',f.registry,f.profile,rows,'p-1',exported['currentPolicies'][0])
        with self.assertRaisesRegex(ValueError,'COMPLETE_POLICY_HISTORY'):
            seed(f.root/'bad.sqlite',f.registry,f.profile,[r for r in rows if r.get('policyVersion')!='1'],'p-1',exported['currentPolicies'][0])


if __name__=='__main__':unittest.main()
