#!/usr/bin/env python3
"""Operator-side enrollment. Check real authority before using a non-synthetic roster."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def b64(value): return base64.urlsafe_b64encode(value).decode().rstrip("=")

def exclusive(path, data, mode=0o600):
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())

def provision(repo, roster, private_dir, identity_dir):
    repo,private_dir,identity_dir = repo.resolve(),private_dir.resolve(),identity_dir.resolve()
    if private_dir == repo or repo in private_dir.parents: raise ValueError("Private client packages must be outside the repository")
    if not isinstance(roster,list) or not roster: raise ValueError("A nonempty enrollment roster is required")
    seen,users_seen = set(),set()
    roles = {"Clinician","ConsentManager","Requester","Auditor","Admin","Researcher"}
    for row in roster:
        if set(row) != {"actorId","username","role","organization","patients"}: raise ValueError("Invalid roster schema")
        for k in ("actorId","username"):
            if not isinstance(row[k],str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}",row[k]): raise ValueError("Invalid actor/username")
        if row["actorId"] in seen or row["username"] in users_seen: raise ValueError("Duplicate actor/username")
        seen.add(row["actorId"]);users_seen.add(row["username"])
        if row["role"] not in roles or not isinstance(row["organization"],str) or not row["organization"].strip(): raise ValueError("Invalid role/institution")
        if not isinstance(row["patients"],list) or not row["patients"] or any(not isinstance(p,str) or not p for p in row["patients"]): raise ValueError("Explicit patient scopes required")
    if identity_dir.exists() and any(identity_dir.iterdir()): raise ValueError("Existing enrollments are never overwritten")
    private_dir.mkdir(parents=True,exist_ok=False,mode=0o700)
    identity_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
    actors,users,credentials = [],[],[]
    for row in roster:
        actor = row["actorId"];password = secrets.token_urlsafe(20)
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        private = key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        salt,iv = secrets.token_bytes(16),secrets.token_bytes(12)
        wrapping_key = hashlib.pbkdf2_hmac("sha256",password.encode(),salt,600000)
        package = {"schema":"EAL_CLIENT_KEY_V1","actorId":actor,"publicKeySPKI":b64(public),"iterations":600000,
                   "salt":b64(salt),"iv":b64(iv),"ciphertext":b64(AESGCM(wrapping_key).encrypt(iv,private,actor.encode()))}
        path = private_dir/(actor+".eal-key.json");exclusive(path,json.dumps(package,indent=2).encode())
        auth_salt = secrets.token_bytes(16)
        hashed = "pbkdf2_sha256$600000$"+b64(auth_salt)+"$"+b64(hashlib.pbkdf2_hmac("sha256",password.encode(),auth_salt,600000))
        actors.append({"actorId":actor,"organization":row["organization"],"role":row["role"],"publicKeySPKI":b64(public),"patients":row["patients"],"enabled":True})
        users.append({"username":row["username"],"actorId":actor,"role":row["role"],"enabled":True,"passwordHash":hashed})
        credentials.append({"username":row["username"],"actorId":actor,"password":password,"keyFile":str(path)})
    registry = json.dumps({"schema":"EAL_ACTOR_REGISTRY_V1","actors":actors},separators=(",",":"),ensure_ascii=True)
    exclusive(identity_dir/"actors.json",registry.encode(),0o644)
    exclusive(identity_dir/"users.json",json.dumps({"users":users},indent=2).encode())
    exclusive(private_dir/"credentials.json",json.dumps(credentials,indent=2).encode())
    exclusive(private_dir/"api.env",("EAL_AUTH_SECRET="+secrets.token_urlsafe(48)+"\nEAL_IDENTITY_DIRECTORY="+str(identity_dir)+"\n").encode())
    policy = repo/"services/fabric/chaincode/receipts-go/actor_registry_policy.go"
    policy.write_text("package main\n\n// Operator-enrolled PUBLIC keys only.\nconst trustedActorsJSON = "+json.dumps(registry)+"\n")
    return {"actors":len(actors),"patients":sorted({p for a in actors for p in a["patients"]}),"publicRegistry":str(identity_dir/"actors.json"),
            "registrySHA256":hashlib.sha256(registry.encode()).hexdigest(),"privateDirectory":str(private_dir),"chaincodeUpgradeRequired":True}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,default=Path(__file__).resolve().parents[2]);p.add_argument("--roster",type=Path)
    p.add_argument("--demo",action="store_true");p.add_argument("--patient",help="Synthetic patient ID for --demo; default: fresh random ID")
    p.add_argument("--private-dir",type=Path,required=True);p.add_argument("--identity-dir",type=Path)
    args = p.parse_args()
    if bool(args.demo) == bool(args.roster): p.error("Choose exactly one of --demo or --roster")
    if args.demo:
        patient = args.patient or "eal-v2-"+uuid.uuid4().hex[:16]
        roster = [{"actorId":name,"username":name,"role":role,"organization":"org-A","patients":[patient]}
                  for name,role in [("clinician1","Clinician"),("consent1","ConsentManager"),("requester1","Requester"),("auditor1","Auditor"),("admin1","Admin")]]
        roster.append({"actorId":"requester2","username":"requester2","role":"Requester","organization":"org-B","patients":[patient]})
    else: roster = json.loads(args.roster.read_text())
    print(json.dumps(provision(args.repo,roster,args.private_dir,args.identity_dir or args.repo/"services/api/data/identity"),indent=2))

if __name__ == "__main__": main()
