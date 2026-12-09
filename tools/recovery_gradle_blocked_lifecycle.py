#!/usr/bin/env python3
"""Triage all retained blocked signatures without waiving the trust policy."""
import argparse
import json
import re
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive, require, digest
from recovery_gradle_extended_publisher import key_records, classify, KEYS, TRUST
from recovery_gradle_trust_diagnosis import RESULTS

LIFECYCLE=(16239359168,"57a34cc2fb120fc12240fa657733464cf49f8db7c0eef7ace1c9d834ce76cf7f")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    trust=open_archive(args.archives,*TRUST)
    ledger=json.loads(trust.read("trust-ledger.json"))
    by={(r["coordinate"],r["filename"]):r for r in ledger}
    require(len(ledger)==len(by)==399,"ledger scope mismatch")
    require(all(r["accepted"] is False and r["publisher_authenticated"] is False for r in ledger),"unexpected trust")
    require(Counter(r["gate"] for r in ledger)=={"PUBLISHER_IDENTITY_PENDING":174,"BLOCK_EXPIRED_KEY":139,"BLOCK_UNAPPROVED_HASH":55,"BLOCK_MISSING_SIGNATURE":31},"unexpected gate counts")
    eligible=json.loads(open_archive(args.archives,*LIFECYCLE).read("publisher-lifecycle.json"))
    require(len(eligible)==174 and {(r["coordinate"],r["filename"]):r["sha256"] for r in eligible}=={k:r["artifact_sha256"] for k,r in by.items() if r["gate"]=="PUBLISHER_IDENTITY_PENDING"},"eligible coverage mismatch")
    require(all(not r["accepted"] and not r["publisher_authenticated"] for r in eligible),"unexpected trust")
    old={}
    for a in RESULTS:
        for line in open_archive(args.archives,*a).read("verification.jsonl").splitlines():
            row=json.loads(line)
            k=(row["coordinate"],row["filename"])
            require(k not in old,"duplicate signature")
            old[k]=row
    require(len(old)==401,"old scope mismatch")
    new={(r["coordinate"],r["filename"]):r for r in json.loads(trust.read("new-signatures.json"))}
    records=defaultdict(list)
    keyzip=open_archive(args.archives,*KEYS)
    with tempfile.TemporaryDirectory() as home:
        for row in json.loads(keyzip.read("normalized-candidates.json")):
            raw=keyzip.read("normalized/"+row["claim"]+".gpg")
            require(digest(raw)==row["normalized_sha256"],"key bytes changed")
            for fp,d in key_records(raw,home).items():
                if d not in records[fp]:
                    records[fp].append(d)
        for n in trust.namelist():
            if re.fullmatch(r"[0-9]+\.gpg",n):
                for fp,d in key_records(trust.read(n),home).items():
                    if d not in records[fp]:
                        records[fp].append(d)
    now=int(time.time())
    blocked=[]
    for k,r in sorted(by.items()):
        gate=r["gate"]
        if gate=="PUBLISHER_IDENTITY_PENDING":
            continue
        e=new.get(k) or old[k]
        status=e.get("status",e.get("signature_status"))
        require(e["artifact_sha256"]==r["artifact_sha256"],"artifact identity mismatch")
        row={"coordinate":k[0],"filename":k[1],"sha256":r["artifact_sha256"],"gate":gate,"signature_status":status,
             "publisher_authenticated":False,"accepted":False,"historical_authorization":"NOT_ESTABLISHED"}
        if gate=="BLOCK_MISSING_SIGNATURE":
            require(status=="SIGNATURE_NOT_FOUND","missing signature mismatch")
            row["lifecycle_status"]=["NOT_APPLICABLE_NO_SIGNATURE"]
        else:
            require(status in ("VALID_SIGNATURE_LIFECYCLE_BLOCKED","VALID_SIGNATURE_WEAK_OR_UNREVIEWED_HASH"),"blocked signature mismatch")
            require((gate=="BLOCK_EXPIRED_KEY" and "EXPKEYSIG" in e["status_codes"]) or (gate=="BLOCK_UNAPPROVED_HASH" and e["hash_algorithm"]=="2"),"prior blocker mismatch")
            primary=e["primary_fingerprint"]
            signer=e["signer_fingerprint"]
            t=int(e["creation_timestamp"])
            pr=records[primary]
            sr=records[signer]
            require(pr and sr,"missing key records")
            states=sorted({classify(d,t,now) for d in pr+sr})
            row.update(primary_fingerprint=primary,signer_fingerprint=signer,hash_algorithm=e["hash_algorithm"],signature_creation_timestamp=t,
                       primary_key_records=pr,signer_key_records=sr,lifecycle_status=states,original_status_codes=e["status_codes"])
        blocked.append(row)
    require(len(blocked)==225,"blocked scope mismatch")
    expired=[r for r in blocked if r["gate"]=="BLOCK_EXPIRED_KEY"]
    sha1=[r for r in blocked if r.get("hash_algorithm")=="2"]
    require(len(sha1)==59,"SHA1 overlap mismatch")
    counts=Counter(r["primary_fingerprint"] for r in expired)
    require(counts["EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"]==124,"expired concentration mismatch")
    report={"inspected_at":now,"blocked":blocked,"expiry_primary_counts":dict(counts),
            "sha1_total":len(sha1),"sha1_expired_overlap":sum(r["gate"]=="BLOCK_EXPIRED_KEY" for r in sha1),
            "interval_counts":dict(Counter(",".join(r["lifecycle_status"]) for r in blocked)),
            "scope":"Recorded intervals in pinned keys, not independent historical authorization or revocation proof",
            "accepted":0}
    (args.output/"blocked-lifecycle.json").write_text(json.dumps(report,indent=2)+"\n")
    print("BLOCKED_LIFECYCLE_SCOPE=225/225")
    print("EXPIRED_PRIMARY_COUNTS="+repr(dict(counts)))
    print("BLOCKED_INTERVAL_RESULTS="+repr(report["interval_counts"]))
    print("SHA1_TOTAL="+str(len(sha1)))
    print("SHA1_EXPIRED_OVERLAP="+str(report["sha1_expired_overlap"]))
    print("FINAL_TRUST_GATE=BLOCKED")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
