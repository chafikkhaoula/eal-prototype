"""Runtime and artifact boundaries for the SQL-only SQLite correction."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
import warnings
import zipfile

from scripts.experiments import build_sqlite_baseline_v2 as builder
from scripts.experiments import sqlite_baseline_v2 as runtime
from scripts.experiments import check_sqlite_pilot_v2 as compatibility
from scripts.security import prepare_sqlite_baseline_v2 as prep


class SQLiteBaselineTests(unittest.TestCase):
    def test_missing_digest_and_wrong_loaded_library_never_pass(self):
        for digest in ('','x'*64,'0'*64):
            with self.subTest(digest=digest):
                with self.assertRaises(RuntimeError):runtime.runtime_facts(digest)

    def test_altered_official_amalgamation_is_rejected_before_compile(self):
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w') as z:
            for name in ('sqlite3.c','sqlite3.h'):z.writestr('sqlite-amalgamation-3540100/'+name,b'changed source')
        with self.assertRaisesRegex(ValueError,'SOURCE_SHA3_MISMATCH'):builder.verified_sources(output.getvalue())

    def test_duplicate_source_members_are_rejected(self):
        output=io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(output,'w') as z:
                z.writestr('sqlite-amalgamation-3540100/sqlite3.c',b'a');z.writestr('sqlite-amalgamation-3540100/sqlite3.c',b'b')
        with self.assertRaisesRegex(ValueError,'UNIQUE_SQLITE_SOURCE_ARCHIVE'):builder.verified_sources(output.getvalue())

    def test_library_bytes_metadata_and_architecture_are_bound(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);raw=b'\x7fELF\x02\x01'+b'\0'*12+b'\x3e\x00'+b'fixture-library'
            sha=hashlib.sha256(raw).hexdigest();(root/'libsqlite3.so.0').write_bytes(raw)
            meta={'schema':'EAL_SQLITE_LIBRARY_BUILD_V1','librarySHA256':sha,'version':runtime.VERSION,
                'sourceId':runtime.SOURCE_ID,'sqlite3cSHA3_256':runtime.C_SHA3_256,'architecture':'linux/amd64'}
            (root/'BUILD.json').write_text(json.dumps(meta));self.assertEqual(prep.read_library(root,sha)[1],meta)
            with self.assertRaisesRegex(prep.preparation.PreparationError,'BINARY_REQUIRED'):prep.read_library(root,'0'*64)
            meta['sourceId']='other';(root/'BUILD.json').write_text(json.dumps(meta))
            with self.assertRaisesRegex(prep.preparation.PreparationError,'UPSTREAM_SQLITE_BUILD'):prep.read_library(root,sha)
            meta['sourceId']=runtime.SOURCE_ID;(root/'BUILD.json').write_text(json.dumps(meta))
            changed=raw[:18]+b'\xb7\x00'+raw[20:];(root/'libsqlite3.so.0').write_bytes(changed)
            changed_sha=hashlib.sha256(changed).hexdigest();meta['librarySHA256']=changed_sha;(root/'BUILD.json').write_text(json.dumps(meta))
            with self.assertRaisesRegex(prep.preparation.PreparationError,'AMD64_ELF'):prep.read_library(root,changed_sha)

    def test_invalid_inputs_stop_before_docker_or_canonical_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            args=SimpleNamespace(library_dir=Path(folder),library_sha256='0'*64)
            with patch.object(prep.activation,'Engine') as engine,patch.object(prep.acceptance,'read_context') as context:
                with self.assertRaises(FileNotFoundError):prep.prepare(args)
                engine.assert_not_called();context.assert_not_called()

    def test_new_helper_is_networkless_and_preserves_all_original_containers(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);source=root/'source';source.mkdir();(source/'activation').mkdir()
            original={'api':{'Id':'original-api','Image':'api-image','State':{'Status':'running'},'Config':{'Env':['SECRET=fixture']},
                'HostConfig':{'RestartPolicy':{'Name':'always'}},'Mounts':[{'Destination':'/app/data/identity','Type':'volume','Name':'existing-identity','RW':False}]},
                'ui':{'Id':'original-ui','Image':'ui-image','State':{'Status':'running'},'Config':{},'HostConfig':{},'Mounts':[]}}
            (source/'activation/journal.json').write_text(json.dumps({'objects':{'api':'original-api','ui':'original-ui'}}))
            report={'registrySHA256':'registry','privateStateDirectory':str(source/'activation'),
                'images':{'api':{'tag':'eal-api:v2-fixture','id':'api-image'},'ui':{'id':'ui-image'}}}
            prepared={'deployment':{'settings':{'PROFILE_VERSION':'fixture-profile'}}}
            raw_library=root/'library';raw_library.write_bytes(b'fixture')
            calls=[];image_id='new-isolated-image'
            class Engine:
                def __init__(self,*a):pass
                def image(self,name):return {'Id':'api-image' if name=='eal-api:v2-fixture' else image_id}
                def inspect(self,name,missing=False):
                    return copy.deepcopy(original[name.removeprefix('eal-')]) if name in ('eal-api','eal-ui') else None
                def call(self,method,path,body=None,missing=False):
                    calls.append((method,path,copy.deepcopy(body)))
                    if method=='GET':return None
                    if path.startswith('/containers/create'):return {'Id':'isolated-helper'}
                    return {}
            compatibility={'result':'PASS','runtime':{'version':runtime.VERSION,'sourceId':runtime.SOURCE_ID,'librarySHA256':'a'*64}}
            command=Mock();command.run.side_effect=lambda step,*args,**kwargs:'"unix:///fixture"' if step=='docker-context' else json.dumps(compatibility) if step=='replay-reviewed-pilot-with-pinned-sqlite' else ''
            args=SimpleNamespace(library_dir=root,library_sha256='a'*64,pilot_archive=root/'unused.zip',activation_report=root/'unused.json',activation_sha256='b'*64)
            with patch.object(prep,'read_library',return_value=(raw_library,{'fixture':True})),patch.object(prep,'read_pilot',return_value={'seed':{'registrySHA256':'registry'}}),\
                patch.object(prep.acceptance,'read_context',return_value=(report,prepared,source,None)),patch.object(prep.activation,'Engine',Engine),\
                patch.object(prep.activation,'Calls',return_value=command),patch.object(prep.Path,'home',return_value=root),patch('builtins.print'):
                prep.prepare(args)
            creation=next(body for method,path,body in calls if path.startswith('/containers/create'))
            self.assertEqual(creation['HostConfig']['NetworkMode'],'none')
            self.assertEqual({m['Target'] for m in creation['HostConfig']['Mounts']},{'/sql-data','/app/data/identity'})
            self.assertTrue(next(m['ReadOnly'] for m in creation['HostConfig']['Mounts'] if m['Target']=='/app/data/identity'))
            self.assertFalse(any('SECRET' in value or 'PASSWORD' in value for value in creation['Env']))
            self.assertFalse(any('/original-' in path for method,path,body in calls if method!='GET'))
            self.assertFalse(any(method=='DELETE' for method,path,body in calls))
            output=next((root/'eal-experiment-runs').glob('*/BASELINE.json'))
            result=json.loads(output.read_text());self.assertEqual(result['newFabricTransactions'],0)
            self.assertEqual(result['performanceSamples'],0);self.assertFalse(result['canonicalApplicationChanged'])

    @unittest.skipUnless(os.environ.get('EAL_SQLITE_TEST_SHA256'),'pinned compiled library test opt-in required')
    def test_actual_dynamic_loader_uses_exact_upstream_build_and_bytes(self):
        value=runtime.runtime_facts(os.environ['EAL_SQLITE_TEST_SHA256'])
        self.assertEqual(value['version'],runtime.VERSION);self.assertEqual(value['sourceId'],runtime.SOURCE_ID)
        self.assertEqual(value['librarySHA256'],os.environ['EAL_SQLITE_TEST_SHA256'])

    @unittest.skipUnless(os.environ.get('EAL_SQLITE_TEST_SHA256'),'pinned compiled library test opt-in required')
    def test_recorded_time_replay_preserves_64_versions_and_138_access_records(self):
        from scripts.security.tests import test_sql_reference_v2 as fixtures
        fixture=fixtures.SQLReferenceTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        fixture.create()
        for version in range(1,64):fixture.create(version=version)
        for _ in range(50):fixture.access()
        initial=fixture.db.export()
        payload={'pilotSHA256':prep.PILOT_SHA256,'seed':{'registrySHA256':initial['registrySHA256'],
            'patient':'p-1','policy':initial['currentPolicies'][0],'receipts':initial['receipts']},'accesses':[]}
        for i in range(138):
            env=fixture.sign('ACCESS_EVALUATE',{'publishReceiptId':'pub-1','targetPart':'bundle','purpose':'treatment' if i%2 else 'emergency'},'requester')
            receipt=fixture.db.submit(env,'requester','ACCESS_EVALUATE');payload['accesses'].append({'envelope':env,'receipt':receipt})
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'actors.json').write_bytes(fixture.registry)
            env={'EAL_SQLITE_LIBRARY_SHA256':os.environ['EAL_SQLITE_TEST_SHA256'],'EAL_SQL_DATABASE':str(root/'reference.sqlite'),
                'EAL_ACTOR_REGISTRY_PATH':str(root/'actors.json'),'PROFILE_VERSION':fixture.profile}
            with patch.dict(os.environ,env),patch('builtins.print'):compatibility.replay(payload)
            report=json.loads((root/'COMPATIBILITY.json').read_text())
            self.assertEqual(report['result'],'PASS');self.assertEqual(report['replayedAccessProjections'],138)
            self.assertEqual(report['sqlRecords'],253);self.assertEqual(report['performanceSamples'],0)
            self.assertEqual(report['newFabricTransactions'],0)


if __name__=='__main__':unittest.main()
