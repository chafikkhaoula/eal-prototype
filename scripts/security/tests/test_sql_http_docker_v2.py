"""Opt-in isolated Docker startup/seed/HTTP test; never connects to Fabric."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid

from scripts.experiments import matched_http_v2 as http
from scripts.security import activate_prepared_v2 as activation
from scripts.security.run_matched_http_v2 import sidecar_configuration, NATIVE_FILES
from scripts.security.tests import test_sql_reference_v2 as fixtures

ROOT = Path(__file__).resolve().parents[3]


@unittest.skipUnless(os.environ.get('EAL_DOCKER_INTEGRATION')=='1','isolated Docker daemon opt-in required')
class SQLHTTPDockerTests(unittest.TestCase):
    def test_new_database_and_read_only_identity_start_matching_http_image(self):
        f=fixtures.SQLReferenceTests();f.setUp();self.addCleanup(f.doCleanups)
        now=datetime.now(timezone.utc);f.time=now.isoformat()
        issued=(now-timedelta(seconds=30)).isoformat();expiry=(now+timedelta(minutes=4)).isoformat()
        p=f.policy(validFrom=(now-timedelta(hours=1)).isoformat(),validUntil=(now+timedelta(days=1)).isoformat())
        f.db.submit(f.sign('CONSENT_UPSERT',p,issuedAt=issued,expiresAt=expiry),'manager','CONSENT_UPSERT')
        exported=f.db.export();token=uuid.uuid4().hex
        base='eal-sql-http-test-base:'+token;derived='eal-sql-http-test:'+token
        subprocess.run(['docker','build','-t',base,str(ROOT/'services/api')],check=True,timeout=420)
        self.addCleanup(lambda:subprocess.run(['docker','image','rm',base],capture_output=True,timeout=30))
        context=ROOT/'scripts/experiments';dockerfile=context/'Dockerfile.sql-http-v2';extra=[]
        pinned=os.environ.get('EAL_SQLITE_TEST_LIBRARY')
        if pinned:
            temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);context=Path(temporary.name)
            for file in ('sql_reference_v2.py','sql_http_reference_v2.py','seed_sql_http_v2.py','sqlite_baseline_v2.py','check_sqlite_pilot_v2.py','Dockerfile.sql-pinned-v2'):
                shutil.copyfile(ROOT/'scripts/experiments'/file,context/file)
            shutil.copyfile(pinned,context/'libsqlite3.so.0');dockerfile=context/'Dockerfile.sql-pinned-v2'
            extra=['--build-arg','EAL_SQLITE_LIBRARY_SHA256='+os.environ['EAL_SQLITE_TEST_SHA256']]
        subprocess.run(['docker','build','--network=none','--pull=false','--build-arg','EAL_API_BASE='+base,*extra,
            '-f',str(dockerfile),'-t',derived,str(context)],check=True,timeout=120)
        self.addCleanup(lambda:subprocess.run(['docker','image','rm',derived],capture_output=True,timeout=30))
        endpoint=os.environ.get('DOCKER_HOST') or json.loads(subprocess.check_output(['docker','context','inspect','--format','{{json .Endpoints.docker.Host}}'],text=True))
        engine=activation.Engine(endpoint);containers=[];volumes=[]
        def cleanup():
            for name in reversed(containers):engine.call('DELETE','/containers/'+name+'?force=1',missing=True)
            for name in reversed(volumes):engine.call('DELETE','/volumes/'+name,missing=True)
        self.addCleanup(cleanup)
        for suffix in ('identity','data'):
            name='eal-sql-http-test-'+suffix+'-'+token
            engine.call('POST','/volumes/create',{'Name':name});volumes.append(name)
        config={'Image':derived,'Cmd':['sleep','600'],'HostConfig':{'NetworkMode':'none','Mounts':[
            {'Type':'volume','Source':volumes[0],'Target':'/app/data/identity','ReadOnly':False}]}}
        name=engine.call('POST','/containers/create',config)['Id'];containers.append(name);engine.call('POST','/containers/'+name+'/start')
        identity=f.root/'identity';identity.mkdir();(identity/'actors.json').write_bytes(f.registry)
        b64=fixtures.base64.urlsafe_b64encode;pw='fixture-password';salt=b'fixture-salt'
        password_hash='pbkdf2_sha256$600000$'+b64(salt).decode().rstrip('=')+'$'+b64(hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,600000)).decode().rstrip('=')
        (identity/'users.json').write_text(json.dumps({'users':[{'username':'requester','actorId':'requester','role':'Requester','enabled':True,'passwordHash':password_hash}]}))
        subprocess.run(['docker','cp',str(identity)+'/.',name+':/app/data/identity'],check=True,timeout=30)
        engine.call('POST','/containers/'+name+'/stop?t=5')
        source={n:http.digest((ROOT/'services/api'/n).read_bytes()) for n in NATIVE_FILES}
        seed={'registrySHA256':http.digest(f.registry),'patient':'p-1','policy':exported['currentPolicies'][0],'receipts':exported['receipts']}
        seed_sha=http.digest(http.canonical(seed))
        api={'Config':{'Env':['EAL_AUTH_SECRET='+'fixture'*10,'EAL_AUTH_USERS_PATH=/app/data/identity/users.json',
            'EAL_ACTOR_REGISTRY_PATH=/app/data/identity/actors.json','PROFILE_VERSION='+f.profile]},
            'HostConfig':{},'Mounts':[{'Type':'volume','Destination':'/app/data/identity','Name':volumes[0],'RW':False}]}
        config=sidecar_configuration(api,derived,'fixture-owner',volumes[1],seed_sha,source)
        config['HostConfig']['PortBindings']['8000/tcp'][0]['HostPort']='0'
        helper=json.loads(json.dumps(config));helper['Cmd']=['sleep','600'];helper['HostConfig'].pop('PortBindings');helper['HostConfig']['NetworkMode']='none'
        name=engine.call('POST','/containers/create',helper)['Id'];containers.append(name);engine.call('POST','/containers/'+name+'/start')
        result=subprocess.run(['docker','exec','-i',name,'python','/opt/eal-sql/seed_sql_http_v2.py'],input=http.canonical(seed),capture_output=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual(json.loads(result.stdout)['seedInputSHA256'],seed_sha)
        engine.call('POST','/containers/'+name+'/stop?t=5')
        name=engine.call('POST','/containers/create',config)['Id'];containers.append(name);engine.call('POST','/containers/'+name+'/start')
        state=engine.inspect(name);port=state['NetworkSettings']['Ports']['8000/tcp'][0]['HostPort'];base='http://127.0.0.1:'+port
        for _ in range(80):
            health=http.request(base,'GET','/health',timeout=.3)
            if health['httpStatus']==200:break
            time.sleep(.2)
        self.assertEqual(health['httpStatus'],200,subprocess.check_output(['docker','logs',name]).decode())
        self.assertEqual(health['body']['sourceFiles'],source);self.assertEqual(health['body']['synchronous'],2)
        if pinned:
            from scripts.experiments.sqlite_baseline_v2 import VERSION,SOURCE_ID
            proof=http.request(base,'GET','/health/sqlite-build')
            self.assertEqual(proof['httpStatus'],200,proof);self.assertEqual(proof['body']['version'],VERSION)
            self.assertEqual(proof['body']['sourceId'],SOURCE_ID)
            self.assertEqual(proof['body']['librarySHA256'],os.environ['EAL_SQLITE_TEST_SHA256'])
        login=http.request(base,'POST','/auth/login',{'username':'requester','password':pw})
        self.assertEqual(login['httpStatus'],200,login)
        now=datetime.now(timezone.utc)
        envelope=f.sign('ACCESS_EVALUATE',{'publishReceiptId':'pub-1','targetPart':'bundle','purpose':'treatment'},'requester',
            issuedAt=(now-timedelta(seconds=5)).isoformat(),expiresAt=(now+timedelta(minutes=3)).isoformat())
        reply=http.request(base,'POST','/access-request',envelope,login['body']['token'])
        self.assertEqual(reply['httpStatus'],200,reply);self.assertEqual(reply['body']['decision'],'GRANTED')
        rid=reply['body']['receiptId'];engine.call('POST','/containers/'+name+'/stop?t=5');engine.call('POST','/containers/'+name+'/start')
        # Ephemeral host ports may be reassigned across a Docker restart. The
        # production pilot uses a fixed loopback port; this CI fixture uses 0.
        port=engine.inspect(name)['NetworkSettings']['Ports']['8000/tcp'][0]['HostPort']
        base='http://127.0.0.1:'+port
        for _ in range(80):
            result=http.request(base,'GET','/requests/'+rid,token=login['body']['token'],timeout=.3)
            if result['httpStatus']==200:break
            time.sleep(.2)
        self.assertEqual(result['httpStatus'],200,{'response':result,'logs':subprocess.check_output(['docker','logs',name]).decode()})
        self.assertEqual(result['body']['receipt'],reply['body']['receipt'])
        self.assertEqual({m['Destination'] for m in state['Mounts']},{'/sql-data','/app/data/identity'})
        self.assertFalse(next(m['RW'] for m in state['Mounts'] if m['Destination']=='/app/data/identity'))


if __name__=='__main__':unittest.main()
