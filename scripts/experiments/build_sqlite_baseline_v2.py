#!/usr/bin/env python3
"""Build a verified public-domain upstream SQLite .so for the SQL-only sidecar.

Run on isolated Linux CI. Official sqlite3.c SHA3-256 is checked before compile;
the resulting library is tested by a separate Python process that loads it.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen
import zipfile
import io

try: from sqlite_baseline_v2 import VERSION, SOURCE_ID, C_SHA3_256, SOURCE_URL
except ModuleNotFoundError: from scripts.experiments.sqlite_baseline_v2 import VERSION, SOURCE_ID, C_SHA3_256, SOURCE_URL

FLAGS = ['-O2','-fPIC','-shared','-DSQLITE_THREADSAFE=1','-DSQLITE_ENABLE_COLUMN_METADATA',
    '-DSQLITE_ENABLE_FTS5','-DSQLITE_ENABLE_RTREE','-Wl,-soname,libsqlite3.so.0']


def verified_sources(raw):
    if len(raw)>8*1024**2:raise ValueError('SQLITE_SOURCE_ARCHIVE_TOO_LARGE')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members=archive.infolist()
        if len({m.filename for m in members})!=len(members) or sum(m.file_size for m in members)>24*1024**2:
            raise ValueError('BOUNDED_UNIQUE_SQLITE_SOURCE_ARCHIVE_REQUIRED')
        prefix='sqlite-amalgamation-3540100/'
        source=archive.read(prefix+'sqlite3.c');header=archive.read(prefix+'sqlite3.h')
    if hashlib.sha3_256(source).hexdigest()!=C_SHA3_256:raise ValueError('OFFICIAL_SQLITE_SOURCE_SHA3_MISMATCH')
    for raw_file in (source,header):
        if re.search(rb'^#define SQLITE_VERSION\s+"'+re.escape(VERSION.encode())+rb'"\s*$',raw_file,re.M) is None or SOURCE_ID.encode() not in raw_file:
            raise ValueError('SQLITE_HEADER_SOURCE_IDENTITY_MISMATCH')
    return source,header


def build(output):
    if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64'):
        raise RuntimeError('LINUX_AMD64_BUILD_REQUIRED')
    output=output.resolve();output.mkdir(parents=True,exist_ok=False)
    with urlopen(Request(SOURCE_URL,headers={'User-Agent':'EAL-reproducible-SQL-baseline/1'}),timeout=60) as response:
        raw=response.read(8*1024**2+1)
    source,header=verified_sources(raw)
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder);(root/'sqlite3.c').write_bytes(source);(root/'sqlite3.h').write_bytes(header)
        compiler=subprocess.check_output(['cc','--version'],text=True).splitlines()[0]
        library=output/'libsqlite3.so.0'
        subprocess.run(['cc',*FLAGS,str(root/'sqlite3.c'),'-o',str(library),'-lpthread','-ldl','-lm'],check=True,timeout=180)
    library_sha=hashlib.sha256(library.read_bytes()).hexdigest()
    # New interpreter: sqlite3 might already be loaded in this builder process.
    script_dir=Path(__file__).resolve().parent
    env={**os.environ,'LD_LIBRARY_PATH':str(output),'PYTHONPATH':str(script_dir)}
    probe="import json,sys;from sqlite_baseline_v2 import runtime_facts;print(json.dumps(runtime_facts(sys.argv[1])))"
    runtime=json.loads(subprocess.check_output([sys.executable,'-c',probe,library_sha],text=True,env=env,timeout=30))
    if runtime['sourceId']!=SOURCE_ID:raise RuntimeError('BUILT_SQLITE_SOURCE_ID_MISMATCH')
    def git(*args):return subprocess.check_output(['git','-C',str(script_dir.parents[1]),*args],text=True).strip()
    metadata={'schema':'EAL_SQLITE_LIBRARY_BUILD_V1','version':VERSION,'sourceId':SOURCE_ID,'sourceURL':SOURCE_URL,
        'sourceArchiveSHA256':hashlib.sha256(raw).hexdigest(),'sqlite3cSHA3_256':C_SHA3_256,
        'librarySHA256':library_sha,'compiler':compiler,'compileFlags':FLAGS+['-lpthread','-ldl','-lm'],
        'sourceCommit':git('rev-parse','HEAD'),'builderSHA256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'runtimeLoaderSHA256':hashlib.sha256((script_dir/'sqlite_baseline_v2.py').read_bytes()).hexdigest(),
        'runtime':runtime,'architecture':'linux/amd64','scope':'Isolated SQL reference only; canonical API/UI not rebuilt'}
    (output/'BUILD.json').write_text(json.dumps(metadata,indent=2)+'\n')
    (output/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in [library,output/'BUILD.json']))
    print('SQLITE_BASELINE_BUILD=PASS|VERSION='+VERSION+'|LIBRARY_SHA256='+library_sha,flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    build(parser.parse_args().output)
