#!/usr/bin/env python3
"""Record public deployment facts before coordinated activation. Does not change services."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess

NAMES = ["eal-api","eal-ui","eal-hapi-fhir","eal-ipfs","couchdb0","couchdb1",
         "orderer.example.com","orderer2.example.com","orderer3.example.com",
         "peer0.org1.example.com","peer1.org1.example.com","peer0.org2.example.com","peer1.org2.example.com",
         "peer0.org3.example.com","peer1.org3.example.com","peer0.org4.example.com"]
PROBE = r'''
import hashlib,json,ssl,subprocess
from pathlib import Path
from app.clients.fabric import fabric_client
from app.core.config import settings
env=fabric_client._peer_env()
result=subprocess.run(["peer","lifecycle","chaincode","querycommitted","--channelID",settings.FABRIC_CHANNEL,
                       "--name",settings.FABRIC_CHAINCODE,"--output","json"],env=env,capture_output=True,text=True,timeout=45,check=True)
certificates=[p for p in (Path(settings.FABRIC_ADMIN_MSP)/"signcerts").iterdir() if p.is_file()]
if len(certificates)!=1: raise RuntimeError("Expected one gateway signing certificate")
der=ssl.PEM_cert_to_DER_cert(certificates[0].read_text())
print(json.dumps({"chaincodeDefinition":json.loads(result.stdout),"gatewayMSP":settings.FABRIC_MSP_ID,
                  "gatewayCertificateSHA256":hashlib.sha256(der).hexdigest(),"channel":settings.FABRIC_CHANNEL}))
'''
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path);args=p.parse_args()
    repo=Path(__file__).resolve().parents[2];stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output=args.output or Path.home()/"eal-experiment-runs"/("v2-preflight-"+stamp+".json")
    if output.exists(): p.error("Previous evidence is never overwritten")
    def run(command):return subprocess.check_output(command,text=True,timeout=60).strip()
    report={"capturedAt":datetime.now(timezone.utc).isoformat(),"newLedgerTransactions":0,
            "gitCommit":run(["git","-C",str(repo),"rev-parse","HEAD"]),"gitStatus":run(["git","-C",str(repo),"status","--short"]),"containers":[],"errors":[]}
    for name in NAMES:
        try:
            # Never export Config.Env, private keys, passwords or the session secret.
            row=json.loads(run(["docker","inspect",name,"--format",'{"name":{{json .Name}},"status":{{json .State.Status}},"image":{{json .Image}},"oom":{{json .State.OOMKilled}},"restarts":{{json .RestartCount}}}']))
            report["containers"].append(row)
        except (OSError,subprocess.SubprocessError,ValueError): report["errors"].append("Inspection unavailable: "+name)
    try:report.update(json.loads(run(["docker","exec","eal-api","python","-c",PROBE])))
    except (OSError,subprocess.SubprocessError,ValueError):report["errors"].append("Read-only definition/public gateway certificate query unavailable")
    report["sourceRegistryPolicySHA256"]=hashlib.sha256((repo/"services/fabric/chaincode/receipts-go/actor_registry_policy.go").read_bytes()).hexdigest()
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x") as stream:json.dump(report,stream,indent=2)
    ready=not report["errors"] and all(c["status"]=="running" for c in report["containers"])
    print("PREFLIGHT="+("RECORDED" if ready else "REVIEW_REQUIRED"))
    print("CHAINCODE_DEFINITION="+json.dumps(report.get("chaincodeDefinition")))
    print("STOPPED_CONTAINERS="+",".join(c["name"].lstrip("/") for c in report["containers"] if c["status"]!="running"))
    print("REPORT="+str(output));print("SERVICES_CHANGED=NO\nNEW_LEDGER_TRANSACTIONS=0")
if __name__=="__main__":main()
