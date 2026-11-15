#!/usr/bin/env python3
"""Prepare and verify a corrected SQL-only baseline against the archived pilot.

Original applications and volumes are unchanged. The new networkless helper has
no client keys, gateway MSP keys or authentication secret. Recorded-time replay
is compatibility evidence; it is not a performance run.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import zipfile
from urllib.parse import quote

ROOT=Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from scripts.security import accept_signed_workflows_v2 as acceptance
from scripts.experiments.sqlite_baseline_v2 import VERSION,SOURCE_ID,C_SHA3_256

activation,preparation=acceptance.activation,acceptance.preparation
require,digest,read_json=acceptance.require,acceptance.digest,acceptance.read_json
PILOT_SHA256='0d7aaf5fd470d970689f30b6eec81dfaa26aef0b4108e8c6ec200b0418e5a197'
FILES=('sql_reference_v2.py','sql_http_reference_v2.py','seed_sql_http_v2.py','sqlite_baseline_v2.py','check_sqlite_pilot_v2.py','Dockerfile.sql-pinned-v2')


def read_library(folder,expected):
    library=folder/'libsqlite3.so.0';metadata=read_json(folder/'BUILD.json')
    require(re.fullmatch(r'[0-9a-f]{64}',expected) and digest(library.read_bytes())==expected,'REVIEWED_SQLITE_BINARY_REQUIRED')
    require(metadata.get('schema')=='EAL_SQLITE_LIBRARY_BUILD_V1' and metadata.get('librarySHA256')==expected
        and metadata.get('version')==VERSION and metadata.get('sourceId')==SOURCE_ID
        and metadata.get('sqlite3cSHA3_256')==C_SHA3_256 and metadata.get('architecture')=='linux/amd64',
        'REVIEWED_UPSTREAM_SQLITE_BUILD_REQUIRED')
    raw=library.read_bytes()
    require(raw[:6]==b'\x7fELF\x02\x01' and raw[18:20]==b'\x3e\x00','LINUX_AMD64_ELF_REQUIRED')
    return library,metadata


def read_pilot(path):
    raw=path.read_bytes();require(digest(raw)==PILOT_SHA256,'UNCHANGED_REVIEWED_PILOT_REQUIRED')
    with zipfile.ZipFile(path) as archive:
        infos=archive.infolist();names=[r.filename for r in infos]
        require(len(names)==len(set(names))==16 and sum(r.file_size for r in infos)<16*1024**2,'BOUNDED_PILOT_ARCHIVE_REQUIRED')
        require(all(len(PurePosixPath(n).parts)==2 and not PurePosixPath(n).is_absolute() and '..' not in PurePosixPath(n).parts for n in names)
            and len({PurePosixPath(n).parts[0] for n in names})==1 and archive.testzip() is None,'PILOT_ARCHIVE_LAYOUT_OR_CRC')
        files={PurePosixPath(n).name:archive.read(n) for n in names}
    manifest=next(n for n in files if n.startswith('MANIFEST-'));checked=[]
    for line in files[manifest].decode().splitlines():
        checksum,name=line.split('  ',1);require(name in files and digest(files[name])==checksum,'PILOT_MANIFEST_DIFFERS');checked.append(name)
    require(len(checked)==len(set(checked))==15 and set(checked)==set(files)-{manifest},'COMPLETE_PILOT_MANIFEST_REQUIRED')
    observations=[json.loads(line) for line in files['OBSERVATIONS.jsonl'].splitlines()]
    batches={r['batch']['index']:r['batch'] for r in observations if r['stage']=='paired-intent'}
    rows=[r for r in observations if r['stage']=='measurement' and r['backend']=='sql']
    require(len(batches)==48 and len(rows)==138 and all(r['httpStatus']==200 and r['passed'] is True for r in rows),'COMPLETED_SQL_PILOT_REQUIRED')
    accesses=[{'envelope':batches[r['batch']]['envelopes'][r['index']]['payload'],'receipt':r['response']['body']['receipt']} for r in rows]
    return {'pilotSHA256':PILOT_SHA256,'seed':json.loads(files['SQL-SEED.json']),'accesses':accesses}


def prepare(args):
    library,build=read_library(args.library_dir.resolve(),args.library_sha256)
    pilot=read_pilot(args.pilot_archive)
    report,prepared,private_source,signer=acceptance.read_context(args.activation_report,args.activation_sha256)
    require(pilot['seed']['registrySHA256']==report['registrySHA256'],'PILOT_ACTIVATION_REGISTRY_DIFFERS')
    name='sqlite-baseline-'+VERSION.replace('.','')+'-'+args.library_sha256[:12]+'-'+args.activation_sha256[:8]
    private=private_source.parent/name;private.mkdir(mode=0o700,exist_ok=True)
    public=Path.home()/'eal-experiment-runs'/name;public.mkdir(mode=0o700,parents=True,exist_ok=True)
    state_path=private/'state.json';calls=activation.Calls(private/'logs')
    source_pins={f:digest((ROOT/'scripts/experiments'/f).read_bytes()) for f in FILES}
    source_pins[Path(__file__).name]=digest(Path(__file__).read_bytes())
    owner=digest(json.dumps({'activation':args.activation_sha256,'library':args.library_sha256,'sources':source_pins},sort_keys=True).encode())
    with (private_source.parent/'sqlite-baseline-exclusive.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise preparation.PreparationError('ANOTHER_SQLITE_PREPARATION_IS_ACTIVE')
        endpoint=os.environ.get('DOCKER_HOST') or json.loads(calls.run('docker-context',['docker','context','inspect','--format','{{json .Endpoints.docker.Host}}']))
        engine=activation.Engine(endpoint)
        if state_path.exists():
            state=read_json(state_path)
            require(state.get('owner')==owner and state.get('complete') is True,'PRESERVED_SQLITE_PREPARATION_REQUIRES_REVIEW_NO_RESET')
            require(engine.image(state['image'])['Id']==state['image'],'PREPARED_IMAGE_MISSING')
            print('SQLITE_BASELINE=READY|REUSED=YES|VERSION='+VERSION,flush=True)
            print('REPORT='+str(public/'BASELINE.json'),flush=True);return
        originals={role:engine.inspect('eal-'+role) for role in ('api','ui')}
        journal=read_json(Path(report['privateStateDirectory'])/'journal.json')
        for role,container in originals.items():
            require(container['Id']==journal['objects'][role] and container['Image']==report['images'][role]['id'],'CANONICAL_DEPLOYMENT_CHANGED:'+role)
        api=originals['api'];tag=report['images']['api']['tag']
        require(engine.image(tag)['Id']==report['images']['api']['id'],'FROZEN_API_BASE_TAG_CHANGED')
        identity=[m for m in api['Mounts'] if m['Destination']=='/app/data/identity']
        require(len(identity)==1 and identity[0]['Type']=='volume' and identity[0]['RW'] is False,'READ_ONLY_ENROLLMENT_VOLUME_REQUIRED')
        state={'owner':owner,'complete':False,'image':None,'container':None,'volume':name.replace('-','_')}
        activation.atomic_json(state_path,state)
        context=private/'build-context';context.mkdir(mode=0o700)
        for file in FILES:shutil.copyfile(ROOT/'scripts/experiments'/file,context/file)
        shutil.copyfile(library,context/'libsqlite3.so.0')
        image_tag='eal-sql-http:sqlite-'+VERSION+'-'+args.library_sha256[:12]+'-'+owner[:12]
        require(engine.call('GET','/images/'+quote(image_tag,safe='')+'/json',missing=True) is None,'EXISTING_SQLITE_IMAGE_TAG_REQUIRES_REVIEW')
        calls.run('build-corrected-sql-only-image',['docker','build','--pull=false','--network=none',
            '--build-arg','EAL_API_BASE='+tag,'--build-arg','EAL_SQLITE_LIBRARY_SHA256='+args.library_sha256,
            '-f',str(context/'Dockerfile.sql-pinned-v2'),'-t',image_tag,str(context)],timeout=240)
        state['image']=engine.image(image_tag)['Id'];activation.atomic_json(state_path,state)
        require(engine.call('GET','/volumes/'+state['volume'],missing=True) is None and engine.inspect(name,missing=True) is None,'EXISTING_COMPATIBILITY_RESOURCES_REQUIRE_REVIEW')
        engine.call('POST','/volumes/create',{'Name':state['volume'],'Labels':{'eal.research.owner':owner}})
        body={'Image':state['image'],'Cmd':['sleep','600'],'Env':['EAL_ACTOR_REGISTRY_PATH=/app/data/identity/actors.json',
            'PROFILE_VERSION='+prepared['deployment']['settings']['PROFILE_VERSION']],
            'Labels':{'eal.research.owner':owner,'eal.research.scope':'offline-sqlite-compatibility'},
            'HostConfig':{'NetworkMode':'none','RestartPolicy':{'Name':'no'},'Mounts':[
                {'Type':'volume','Source':identity[0]['Name'],'Target':'/app/data/identity','ReadOnly':True},
                {'Type':'volume','Source':state['volume'],'Target':'/sql-data','ReadOnly':False}]}}
        value=engine.call('POST','/containers/create?name='+name,body);state['container']=value['Id'];activation.atomic_json(state_path,state)
        engine.call('POST','/containers/'+state['container']+'/start')
        try:
            compatibility=json.loads(calls.run('replay-reviewed-pilot-with-pinned-sqlite',
                ['docker','exec','-i',name,'python','/opt/eal-sql/check_sqlite_pilot_v2.py'],pilot,timeout=180))
        finally:engine.call('POST','/containers/'+state['container']+'/stop?t=5')
        require(compatibility.get('result')=='PASS' and compatibility['runtime']['version']==VERSION
            and compatibility['runtime']['sourceId']==SOURCE_ID and compatibility['runtime']['librarySHA256']==args.library_sha256,
            'CORRECTED_SQLITE_COMPATIBILITY_FAILED')
        for role,old in originals.items():
            actual=engine.inspect('eal-'+role)
            require(all(actual[key]==old[key] for key in ('Id','Image','Config','HostConfig'))
                and {m['Destination']:m for m in actual['Mounts']}=={m['Destination']:m for m in old['Mounts']}
                and actual['State']['Status']==old['State']['Status'],'CANONICAL_SERVICES_CHANGED:'+role)
        baseline={'schema':'EAL_CORRECTED_SQLITE_BASELINE_V1','result':'READY','activationSHA256':args.activation_sha256,
            'previousPilotSHA256':PILOT_SHA256,'previousOperatorReportedDebianPackage':'3.46.1-7+deb13u2',
            'image':{'tag':image_tag,'id':state['image'],'base':report['images']['api']},'libraryBuild':build,
            'compatibility':compatibility,'sourcePins':source_pins,'canonicalApplicationChanged':False,
            'newFabricTransactions':0,'newHTTPBusinessPosts':0,'performanceSamples':0,
            'nextAction':'FREEZE_MATCHED_FULL_PROTOCOL_WITH_THIS_SEPARATE_SQL_BASELINE'}
        preparation.write_private(public/'BASELINE.json',acceptance.json_bytes(baseline))
        preparation.write_private(public/'COMPATIBILITY.json',acceptance.json_bytes(compatibility))
        state['complete']=True;activation.atomic_json(state_path,state)
        print('SQLITE_BASELINE=READY|VERSION='+VERSION+'|RECORDED_ACCESS_REPLAYS=138/138',flush=True)
        print('CANONICAL_API_UI_CHANGED=NO|NEW_FABRIC_TRANSACTIONS=0|NEW_HTTP_BUSINESS_POSTS=0',flush=True)
        print('BASELINE_IMAGE='+state['image'],flush=True);print('REPORT='+str(public/'BASELINE.json'),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--activation-report',type=Path,required=True);parser.add_argument('--activation-sha256',required=True)
    parser.add_argument('--library-dir',type=Path,required=True);parser.add_argument('--library-sha256',required=True)
    parser.add_argument('--pilot-archive',type=Path,required=True)
    try:prepare(parser.parse_args())
    except Exception as error:
        print('SQLITE_BASELINE=INCOMPLETE',flush=True)
        print('ERROR='+str(error) if isinstance(error,preparation.PreparationError) else 'ERROR='+type(error).__name__,file=sys.stderr)
        sys.exit(1)
