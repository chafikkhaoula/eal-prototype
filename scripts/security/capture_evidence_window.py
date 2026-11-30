#!/usr/bin/env python3
"""Capture a bounded contiguous native ledger window and seven exports without submitting transactions."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PEERS=[("peer0.org1.example.com",7051,1),("peer1.org1.example.com",8051,1),
       ("peer0.org2.example.com",9051,2),("peer1.org2.example.com",10051,2),
       ("peer0.org3.example.com",11051,3),("peer1.org3.example.com",12051,3),("peer0.org4.example.com",13051,4)]
def inside(first,last,patients):
    from app.clients.fabric import fabric_client
    from app.core.config import settings
    result={"schema":"EAL_LEDGER_WINDOW_V2","blocks":[],"peerBlocks":{},"exports":{}}
    for name,port,org in PEERS:
        cert=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/peers/{name}/tls/ca.crt"
        env=fabric_client._peer_env(peer_address=f"{name}:{port}",peer_tls_cert=cert)
        def query(chaincode,arguments):
            command=["peer","chaincode","query","-C",settings.FABRIC_CHANNEL,"-n",chaincode,"-c",json.dumps({"Args":arguments},separators=(",",":")),"--raw"]
            value=subprocess.run(command,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            if value.returncode:raise RuntimeError("Read-only query failed for "+name)
            return value.stdout
        blocks=[]
        for number in range(first,last+1):
            raw=query("qscc",["GetBlockByNumber",settings.FABRIC_CHANNEL,str(number)])
            blocks.append({"number":number,"protobufBase64":base64.b64encode(raw).decode()})
        result["peerBlocks"][name]=blocks;receipts=[]
        for patient in patients:receipts.extend(json.loads(query(settings.FABRIC_CHAINCODE,["GetPatientTimeline",patient])) or [])
        result["exports"][name]=receipts;print("CAPTURED_PEER="+name,file=sys.stderr)
    result["blocks"]=result["peerBlocks"][PEERS[0][0]]
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--first",type=int,required=True);p.add_argument("--last",type=int,required=True)
    p.add_argument("--patient",action="append",required=True);p.add_argument("--output",type=Path);p.add_argument("--inside-container",action="store_true")
    args=p.parse_args()
    if args.first<0 or args.last<args.first or args.last-args.first>=500:p.error("Choose 1..500 contiguous blocks")
    if len(set(args.patient))!=len(args.patient):p.error("Patient identifiers must be unique")
    if args.inside_container:print(json.dumps(inside(args.first,args.last,args.patient),separators=(",",":")));return
    if args.output is None:p.error("--output is required on the host")
    if args.output.exists():p.error("Previous evidence is never overwritten")
    command=["docker","exec","eal-api","python","/app-root/scripts/security/capture_evidence_window.py","--inside-container","--first",str(args.first),"--last",str(args.last)]
    for patient in args.patient:command.extend(["--patient",patient])
    value=subprocess.run(command,stdout=subprocess.PIPE,check=True)
    if json.loads(value.stdout).get("schema")!="EAL_LEDGER_WINDOW_V2":raise RuntimeError("Unexpected capture format")
    with args.output.open("xb") as stream:stream.write(value.stdout)
    print("CAPTURE="+str(args.output));print("CAPTURE_SHA256="+hashlib.sha256(value.stdout).hexdigest());print("NEW_LEDGER_TRANSACTIONS=0")
if __name__=="__main__":main()
