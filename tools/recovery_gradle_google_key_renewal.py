#!/usr/bin/env python3
"""Compare pinned Android signing subkeys with the official Google public key.

Linux key publication corroborates primary identity, not blanket Maven authorization.
Never change system keyrings or bypass expiry.
"""
import argparse
import json
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive,require,digest,NoRedirect
from recovery_gradle_extended_publisher import key_records,classify
from recovery_gradle_key_normalization import gpg

BLOCKED=(16240107980,"071e4bd84a12b9f64e8bebb5cde1088dc9e2143d4193ffbbc722c62dcfff15b9")
PRIMARY="EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"
SIGNERS={"A5F483CD733A4EBAEA378B2AE88979FB9B30ACF2":119,"8461EFA0E74ABAE010DE66994EB27DB2A3B88B8B":5}
URL="https://dl.google.com/linux/linux_signing_key.pub"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    blocked=json.loads(open_archive(args.archives,*BLOCKED).read("blocked-lifecycle.json"))["blocked"]
    require(len(blocked)==225 and all(not r["accepted"] for r in blocked),"unexpected blocked scope")
    rows=[r for r in blocked if r.get("primary_fingerprint")==PRIMARY]
    require(len(rows)==124 and all(r["gate"]=="BLOCK_EXPIRED_KEY" for r in rows),"unexpected Google scope")
    require(Counter(r["signer_fingerprint"] for r in rows)==SIGNERS,"unexpected subkey counts")
    require(len({(r["coordinate"],r["filename"]) for r in rows})==124,"duplicate artifact")
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(URL,headers={"User-Agent":"NegrecoDroid-Google-Key-Audit/1.0","Accept-Encoding":"identity"})
    with opener.open(req,timeout=30) as response:
        raw=response.read(2*1024*1024+1)
        require(response.status==200 and response.geturl()==URL and 0<len(raw)<=2*1024*1024,"invalid official key response")
    (args.report/"google-linux-signing-key.pub").write_bytes(raw)
    with tempfile.TemporaryDirectory() as home:
        imported=gpg(home,"--import",data=raw)
        require(imported.returncode==0,"official key import failed")
        exported=gpg(home,"--export",PRIMARY)
        require(exported.returncode==0 and exported.stdout,"expected primary absent")
        records=key_records(exported.stdout,home)
        require({fp for fp,d in records.items() if d["kind"]=="pub"}=={PRIMARY},"unexpected primary")
        (args.report/"google-primary.gpg").write_bytes(exported.stdout)
        # Check the key's self-signatures and subkey binding signatures in isolation.
        checked=gpg(home,"--with-colons","--check-sigs",PRIMARY)
        require(checked.returncode==0,"self-signature inspection failed")
        (args.report/"binding-check.txt").write_bytes(checked.stdout)
    now=int(time.time())
    results=[]
    for r in rows:
        signer=r["signer_fingerprint"]
        current=records.get(signer)
        prior=r["signer_key_records"]
        require(len(prior)==1 and prior[0]["kind"]=="sub","ambiguous pinned signer metadata")
        old=prior[0]
        if current is None:
            outcome="HISTORICAL_SUBKEY_NOT_PUBLISHED"
        elif current["kind"]!="sub" or current["created"]!=old["created"]:
            outcome="KEY_RECORD_CONFLICT"
        elif current["validity"] in ("r","d","i"):
            outcome="OFFICIAL_KEY_REVOKED_DISABLED_OR_INVALID"
        elif current["expires"] and current["expires"]<=now:
            outcome="OFFICIAL_SUBKEY_STILL_EXPIRED"
        elif current["expires"]!=old["expires"]:
            outcome="RECORDED_EXPIRY_CHANGED_REVIEW_REQUIRED"
        else:
            outcome="NO_RENEWAL_ESTABLISHED"
        results.append({"coordinate":r["coordinate"],"filename":r["filename"],"sha256":r["sha256"],"primary_fingerprint":PRIMARY,
                        "signer_fingerprint":signer,"prior_subkey":old,"official_subkey":current,
                        "signature_creation_timestamp":r["signature_creation_timestamp"],
                        "official_interval":classify(current,r["signature_creation_timestamp"],now) if current else "UNKNOWN",
                        "renewal_status":outcome,"gate":r["gate"],"publisher_authenticated":False,"accepted":False})
    report={"source":URL,"source_sha256":digest(raw),"inspected_at":now,"official_records":records,
            "results":results,"outcomes":dict(Counter(r["renewal_status"] for r in results)),
            "scope":"Google Linux key publication; Android Maven authorization and historical validity not established"}
    (args.report/"renewal.json").write_text(json.dumps(report,indent=2)+"\n")
    print("GOOGLE_PRIMARY_REFERENCE_MATCH")
    print("GOOGLE_SUBKEY_SCOPE=124/124")
    print("GOOGLE_RENEWAL_RESULTS="+repr(report["outcomes"]))
    for fp in SIGNERS:
        print("GOOGLE_SUBKEY|"+fp+"|"+json.dumps(records.get(fp),sort_keys=True))
    print("FINAL_TRUST_GATE=BLOCKED")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
