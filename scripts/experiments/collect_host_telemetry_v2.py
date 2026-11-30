#!/usr/bin/env python3
"""Read-only WSL/Docker counters; never opens SQLite or requests a checkpoint."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import signal
import subprocess
import time

RUNNING = True
SQL_FILES = r'''
import json,os
files={}
for name in ('reference.sqlite','reference.sqlite-wal','reference.sqlite-shm'):
 try:
  s=os.stat('/sql-data/'+name);files[name]={'bytes':s.st_size,'mtimeNs':s.st_mtime_ns}
 except FileNotFoundError:files[name]=None
print(json.dumps(files))
'''


def host_sample(root=Path('/proc')):
    value = {}
    for name in ('stat', 'meminfo', 'vmstat', 'diskstats', 'pressure/cpu', 'pressure/io', 'pressure/memory'):
        try: value[name] = (root / name).read_text()
        except OSError as error: value[name] = {'error': type(error).__name__}
    return value


def command_sample(arguments):
    try:
        response = subprocess.run(arguments, capture_output=True, text=True, timeout=8)
        return {'exitCode': response.returncode, 'stdout': response.stdout, 'stderr': response.stderr[-1000:]}
    except subprocess.TimeoutExpired: return {'error': 'TimeoutExpired'}


def stop(*_):
    global RUNNING
    RUNNING = False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sql-container', required=True)
    parser.add_argument('--containers', nargs='+', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'eal-sql-http-full-[a-z0-9-]+', args.sql_container): raise ValueError('Owned SQL container required')
    if not all(re.fullmatch(r'(?:eal-(?:api|ui|hapi-fhir|hapi-postgres|ipfs)|couchdb[01]|orderer[23]?\.example\.com|peer[01]\.org[1-4]\.example\.com|dev-peer[^/\s]+|eal-sql-http-full-[a-z0-9-]+)', n) for n in args.containers):
        raise ValueError('Only reviewed experiment containers allowed')
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    iteration, docker_at = 0, 0.0
    with args.output.open('x') as stream:
        while RUNNING:
            started = time.monotonic()
            row = {'at': datetime.now(timezone.utc).isoformat(), 'monotonicNs': time.monotonic_ns(),
                'kind': 'sample', 'host': host_sample()}
            if started >= docker_at:
                row['docker'] = command_sample(['docker', 'stats', '--no-stream', '--format', '{{json .}}', *args.containers])
                row['sqlFiles'] = command_sample(['docker', 'exec', args.sql_container, 'python', '-c', SQL_FILES])
                docker_at = time.monotonic() + 15
            stream.write(json.dumps(row, separators=(',', ':')) + '\n'); stream.flush()
            iteration += 1
            while RUNNING and time.monotonic() - started < 2: time.sleep(.1)
        stream.write(json.dumps({'kind': 'stopped', 'samples': iteration, 'at': datetime.now(timezone.utc).isoformat()}) + '\n')
        stream.flush()


if __name__ == '__main__': main()
