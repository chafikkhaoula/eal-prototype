"""Fresh-connection, paired microbatch HTTP measurement. No automatic retries."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import math
import threading
import time
from urllib.parse import urlsplit

OUTCOMES = (
    ('granted', 'RequesterA', 'treatment', 'GRANTED', 'Allowed by policy'),
    ('denied_organization', 'RequesterB', 'treatment', 'DENIED', 'Requesting organization not allowed'),
    ('denied_purpose', 'RequesterA', 'emergency', 'DENIED', 'Purpose not allowed'),
)


def canonical(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
def digest(value): return hashlib.sha256(value).hexdigest()


def request(base, method, route, payload=None, token=None, *, timeout=125, limit=32*1024**2):
    endpoint = urlsplit(base)
    if endpoint.scheme != 'http' or endpoint.hostname != '127.0.0.1' or endpoint.path or endpoint.query or endpoint.fragment or endpoint.username:
        raise ValueError('Explicit loopback HTTP endpoint required')
    raw = None if payload is None else canonical(payload)
    headers = {'Content-Type': 'application/json', 'Connection': 'close'}
    if token: headers['Authorization'] = 'Bearer ' + token
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=timeout)
    value = {'httpStatus': None, 'jsonObject': False, 'body': None, 'requestSHA256': digest(raw or b'')}
    # Encoding, headers, connection-object creation and signing are outside the
    # interval. TCP connection establishment, body read and JSON parse are inside.
    started = time.perf_counter_ns()
    data = None
    try:
        connection.request(method, route, raw, headers)
        response = connection.getresponse(); value['httpStatus'] = response.status
        data = response.read(limit + 1)
        if len(data) > limit: raise ValueError('HTTP response exceeds limit')
        try:
            value['body'] = json.loads(data, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
            value['jsonObject'] = isinstance(value['body'], dict)
        except (ValueError, UnicodeError): value['parseError'] = True
    except (OSError, http.client.HTTPException, ValueError) as error:
        value['transportError'] = type(error).__name__
        if isinstance(error, http.client.IncompleteRead): data = error.partial
    finally:
        value['elapsedNs'] = time.perf_counter_ns() - started
        connection.close()
    if data is not None:
        value['rawSHA256'] = digest(data)
        value['rawText'] = data.decode('utf-8', errors='replace')
    return value


def batch(base, envelopes, tokens, sender=request):
    barrier = threading.Barrier(len(envelopes))
    def one(index):
        barrier.wait(timeout=20)
        return sender(base, 'POST', '/access-request', envelopes[index]['payload'], tokens[envelopes[index]['actorId']])
    with ThreadPoolExecutor(max_workers=len(envelopes)) as pool:
        return list(pool.map(one, range(len(envelopes))))


def paired_order(index): return ('fabric', 'sql') if index % 2 == 0 else ('sql', 'fabric')


def summarize(rows):
    groups = {}
    for row in rows:
        if row['warmup']: continue
        key = (row['backend'], row['outcome'], row['clients'], row['repeat'])
        groups.setdefault(key, []).append(row)
    result = []
    for key, attempts in sorted(groups.items()):
        samples = sorted(r['elapsedNs'] / 1e6 for r in attempts if r['passed'])
        def quantile(p):
            if not samples: return None
            rank = (len(samples) - 1) * p; low = math.floor(rank); high = math.ceil(rank)
            return samples[low] + (samples[high] - samples[low]) * (rank - low)
        result.append(dict(zip(('backend','outcome','clients','repeat'), key), attempts=len(attempts),
            failures=sum(not r['passed'] for r in attempts), successfulSamples=len(samples),
            medianMs=quantile(.5), p95Ms=quantile(.95), p95Method='linear interpolation over successful attempts; pilot p95 is descriptive only',
            minMs=samples[0] if samples else None, maxMs=samples[-1] if samples else None))
    return result
