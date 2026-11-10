#!/usr/bin/env python3
"""Sign locally and preserve each measured API attempt; no private key goes to the gateway."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def b64(value): return base64.urlsafe_b64encode(value).decode().rstrip("=")
def unb64(value): return base64.urlsafe_b64decode(value+"="*(-len(value)%4))
def unlock(package, password):
    if package["schema"] != "EAL_CLIENT_KEY_V1" or package["iterations"] != 600000: raise ValueError("Unsupported key package")
    derived = hashlib.pbkdf2_hmac("sha256",password.encode(),unb64(package["salt"]),600000)
    private = serialization.load_der_private_key(AESGCM(derived).decrypt(unb64(package["iv"]),unb64(package["ciphertext"]),package["actorId"].encode()),password=None)
    if not isinstance(private,ec.EllipticCurvePrivateKey) or not isinstance(private.curve,ec.SECP256R1): raise ValueError("P-256 key required")
    public = private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if b64(public) != package["publicKeySPKI"]: raise ValueError("Key package mismatch")
    return private

def sign(private, actor_id, operation, patient, parameters, profile):
    now = datetime.now(timezone.utc)-timedelta(seconds=5)
    request = {"schema":"EAL_SIGNED_REQUEST_V1","actorId":actor_id,"operation":operation,"requestId":str(uuid.uuid4()),
               "issuedAt":now.isoformat(),"expiresAt":(now+timedelta(minutes=4)).isoformat(),"patientPseudoId":patient,
               "profileVersion":profile,"parameters":parameters}
    body = json.dumps(request,separators=(",",":"),ensure_ascii=True,allow_nan=False)
    r,s = utils.decode_dss_signature(private.sign(b"EAL_SIGNED_REQUEST_V1\n"+body.encode(),ec.ECDSA(hashes.SHA256())))
    return {"body":body,"signature":b64(r.to_bytes(32)+s.to_bytes(32))}

def post(base, route, payload, token=None):
    request = urllib.request.Request(base+route,json.dumps(payload).encode(),{"Content-Type":"application/json",**({"Authorization":"Bearer "+token} if token else {})})
    try:
        with urllib.request.urlopen(request,timeout=150) as response: return response.status,json.load(response)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8",errors="replace")
        try: value = json.loads(body)
        except ValueError: value = {"rawBody":body}
        return error.code,value

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",default="http://127.0.0.1:8000");p.add_argument("--username",required=True);p.add_argument("--key",type=Path,required=True)
    p.add_argument("--patient",required=True);p.add_argument("--operation",choices=["CONSENT_UPSERT","CONSENT_REVOKE","ACCESS_EVALUATE"],required=True)
    p.add_argument("--parameters",type=Path,required=True);p.add_argument("--profile",default="eal-ig-lite-1.0.0")
    p.add_argument("--iterations",type=int,default=1);p.add_argument("--clients",type=int,default=1)
    p.add_argument("--expected-decision",choices=["GRANTED","DENIED"]);p.add_argument("--output",type=Path,required=True)
    args = p.parse_args();journal = args.output.with_suffix(args.output.suffix+".observations.jsonl")
    if not 1 <= args.clients <= 50 or not 1 <= args.iterations <= 5000: p.error("clients 1..50, iterations 1..5000")
    if args.operation != "ACCESS_EVALUATE" and args.iterations != 1: p.error("One explicit versioned consent mutation per invocation")
    if args.operation == "ACCESS_EVALUATE" and args.iterations > 1 and not args.expected_decision: p.error("Repeated access needs --expected-decision")
    if args.output.exists() or journal.exists(): p.error("Existing evidence is never overwritten")
    package = json.loads(args.key.read_text());password = getpass.getpass("Account/key password: ");private = unlock(package,password)
    status,session = post(args.base,"/auth/login",{"username":args.username,"password":password});del password
    if status != 200 or session["user"]["actorId"] != package["actorId"] or session["user"]["publicKeySPKI"] != package["publicKeySPKI"]: raise RuntimeError("Login/actor binding failed")
    parameters = json.loads(args.parameters.read_text())
    route = {"CONSENT_UPSERT":"/consent","CONSENT_REVOKE":"/consent/revoke","ACCESS_EVALUATE":"/access-request"}[args.operation]
    def git(*command):
        try: return subprocess.check_output(["git","-C",str(Path(__file__).resolve().parents[2]),*command],text=True).strip()
        except (OSError,subprocess.SubprocessError): return None
    metadata = {"schema":"EAL_SIGNED_API_MEASUREMENT_V1","startedAt":datetime.now(timezone.utc).isoformat(),"boundary":"HTTP request to parsed response; client signing/login excluded",
                "clientCommit":git("rev-parse","HEAD"),"clientDirty":bool(git("status","--porcelain")),"clientScriptSHA256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "python":platform.python_version(),"platform":platform.platform(),"actorId":package["actorId"],"profileVersion":args.profile,"patientPseudoId":args.patient,
                "operation":args.operation,"parameters":parameters,"clients":args.clients,"expectedAttempts":args.iterations,"expectedDecision":args.expected_decision,
                "deploymentVersion":"Record the actual running definition and image digests separately; client git is not deployed version proof"}
    lock = threading.Lock()
    with journal.open("x") as stream:
        def persist(value):
            with lock: stream.write(json.dumps(value,allow_nan=False)+"\n");stream.flush();os.fsync(stream.fileno())
        persist({"metadata":metadata})
        def attempt(index):
            envelope = sign(private,package["actorId"],args.operation,args.patient,parameters,args.profile)
            request = json.loads(envelope["body"])
            rid = "signed-"+hashlib.sha256((package["actorId"]+"\0"+request["requestId"]).encode()).hexdigest();start = time.perf_counter()
            try:
                status,value = post(args.base,route,envelope,session["token"])
                row = {"index":index,"elapsedMs":(time.perf_counter()-start)*1000,"httpStatus":status,"status":value.get("status"),"decision":value.get("decision"),"receiptId":rid,"response":value,
                       "passed":status == 200 and value.get("status") == "committed" and value.get("receiptId") == rid and (not args.expected_decision or value.get("decision") == args.expected_decision)}
            except Exception as error:
                row = {"index":index,"elapsedMs":(time.perf_counter()-start)*1000,"httpStatus":None,"status":"unknown","receiptId":rid,"error":type(error).__name__,"passed":False}
            persist(row);return row
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=args.clients) as pool: rows = list(pool.map(attempt,range(args.iterations)))
    report = {**metadata,"capturedAt":datetime.now(timezone.utc).isoformat(),"elapsedWallSeconds":time.perf_counter()-start,"attempts":len(rows),"failures":sum(not r["passed"] for r in rows),"results":rows}
    with args.output.open("x") as output: json.dump(report,output,indent=2)
    print("RESULTS="+str(args.output))
    if report["failures"]: raise SystemExit(1)

if __name__ == "__main__": main()
