"""Pinned SQL-only runtime. Never changes the canonical gateway's SQLite.

The upstream version/source ID and actual loaded .so must all match. A numeric
Debian version or an LD_LIBRARY_PATH value alone is not build evidence.
"""
import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3

VERSION = '3.54.1'
SOURCE_ID = '2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76'
C_SHA3_256 = 'e2b869d3003b33c942b7dd7063604fbc53553e1b66609570df39b9b7b558ee81'
SOURCE_URL = 'https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip'


def runtime_facts(expected_library_sha256):
    if not re.fullmatch(r'[0-9a-f]{64}', expected_library_sha256): raise RuntimeError('SQLITE_LIBRARY_DIGEST_REQUIRED')
    with closing(sqlite3.connect(':memory:')) as con:
        source_id = con.execute('SELECT sqlite_source_id()').fetchone()[0]
        options = sorted(r[0] for r in con.execute('PRAGMA compile_options'))
    if sqlite3.sqlite_version != VERSION or source_id != SOURCE_ID:
        raise RuntimeError('PINNED_SQLITE_RUNTIME_NOT_LOADED')
    # This deployment is Linux/amd64; inspect actual dynamic loader mappings.
    # Do not report memory addresses or accept a merely present unused library.
    loaded = set()
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields)==6 and fields[-1].endswith('/libsqlite3.so.0'):
            loaded.add(Path(fields[-1]).resolve())
    if len(loaded)!=1: raise RuntimeError('ONE_ACTUALLY_MAPPED_SQLITE_LIBRARY_REQUIRED')
    path = loaded.pop();digest=hashlib.sha256(path.read_bytes()).hexdigest()
    if digest!=expected_library_sha256: raise RuntimeError('LOADED_SQLITE_LIBRARY_DIGEST_DIFFERS')
    if 'THREADSAFE=1' not in options or sqlite3.threadsafety!=3:
        raise RuntimeError('SERIALIZED_SQLITE_BUILD_REQUIRED')
    return {'schema':'EAL_PINNED_SQLITE_RUNTIME_V1','version':sqlite3.sqlite_version,'sourceId':source_id,
        'librarySHA256':digest,'libraryPath':str(path),'compileOptions':options,'dbapiThreadsafety':sqlite3.threadsafety}


def create_from_environment():
    facts=runtime_facts(os.environ['EAL_SQLITE_LIBRARY_SHA256'])
    try: from sql_http_reference_v2 import create_from_environment as create
    except ModuleNotFoundError: from scripts.experiments.sql_http_reference_v2 import create_from_environment as create
    app=create()
    @app.get('/health/sqlite-build')
    def sqlite_build():return facts
    return app
