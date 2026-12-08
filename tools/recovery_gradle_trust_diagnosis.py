#!/usr/bin/env python3
"""Diagnose cross-repository signature mismatch without accepting alternative bytes."""
import argparse
import hashlib
import json
import subprocess
import tempfile
import urllib.request
import urllib.error
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from recovery_gradle_signature_reconcile import open_archive, require, digest, ARCHIVES
from recovery_gradle_normalized_verify import verify
from recovery_gradle_upstream_sidecars import GOOGLE, CENTRAL, RedirectGuard

RESULTS=[
 (16172359893,"e5b851bd5d859cdebb82bba2ddd79b0ae664f3da121a0c8c8b5a779a47739978"),
 (16174785415,"214c3127fb4aa00aef5f41e301698bdcb2336c6c4ca80469c8837ed31a1389ce"),
 (16172809284,"36b2e1df8813871c2dbe4ad9cc7f594e654240ef05834ae3100f227a81d825a6"),
 (16174271173,"4e85c8e293539f8be481f2ab1f9f618c97f9912eb906d16bf44bea8f38a8f652"),
]
KEY=(16173027401,"e2da560a609c69e6e47d42fa872fb7e9a6620de52cffdfc6355bf365642f74bc")
COORD="com.android.tools.build:transform-api:2.0.0-deprecated-use-gradle-api"
CLAIM="C4C8CB73B1435348"
FP="3872ED7D5904493D23D78FA2C4C8CB73B1435348"

def get(opener,url,limit):
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"NegrecoDroid-Repository-Diagnosis/1.0","Accept-Encoding":"identity"})
        with opener.open(req,timeout=20) as r:
            raw=r.read(limit+1)
            if r.status!=200 or not raw or len(raw)>limit:
                return {"status":"INVALID_RESPONSE","url":url},None
            return {"status":"FETCHED","url":url,"effective_url":r.geturl(),"sha256":digest(raw),"bytes":len(raw)},raw
    except urllib.error.HTTPError as e:
        return {"status":"HTTP_"+str(e.code),"url":url},None
    except (urllib.error.URLError,TimeoutError,OSError):
        return {"status":"FETCH_ERROR","url":url},None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    records=[]
    surveys={}
    for index,item in enumerate(RESULTS):
        current=open_archive(args.archives,*item)
        survey=open_archive(args.archives,*ARCHIVES[index])
        rows=[json.loads(x) for x in current.read("verification.jsonl").splitlines()]
        earlier=[json.loads(x) for x in survey.read("signatures.jsonl").splitlines()]
        require(len(rows)==len(earlier),"shard length mismatch")
        for r,s in zip(rows,earlier):
            require(all(r[k]==s[k] for k in ("coordinate","filename","artifact_sha256","signature_sha256","claimed_issuer_fingerprints","claimed_issuer_keyids")),"record mismatch")
            require(r["publisher_identity"]=="NOT_ESTABLISHED","unexpected trust")
            k=(r["coordinate"],r["filename"])
            require(k not in surveys,"duplicate")
            surveys[k]=(s,survey)
            records.append(r)
    counts=Counter(r["status"] for r in records)
    require(len(records)==401 and counts=={"CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED":174,"VALID_SIGNATURE_LIFECYCLE_BLOCKED":140,"VALID_SIGNATURE_WEAK_OR_UNREVIEWED_HASH":54,"SIGNATURE_NOT_FOUND":31,"SIGNATURE_NOT_QUALIFIED":2},"unexpected verification totals")
    require(sum(r.get("byte_verification")=="BYTE_MATCH" for r in records)==370,"byte coverage mismatch")
    failed=[r for r in records if r["status"]=="SIGNATURE_NOT_QUALIFIED"]
    require(all(r["coordinate"]==COORD and "BADSIG" in r["status_codes"] for r in failed),"unexpected BADSIG scope")
    z=open_archive(args.archives,*KEY)
    keys=json.loads(z.read("normalized-candidates.json"))
    key=next(r for r in keys if r["claim"]==CLAIM)
    raw_key=z.read("normalized/"+CLAIM+".gpg")
    require(digest(raw_key)==key["normalized_sha256"] and key["signer_candidate"]==key["primary_candidate"]==FP,"key mismatch")
    opener=urllib.request.build_opener(RedirectGuard())
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        home=root/"gnupg"
        home.mkdir(mode=0o700)
        ring=root/"candidate.gpg"
        ring.write_bytes(raw_key)
        for r in failed:
            k=(r["coordinate"],r["filename"])
            s,survey=surveys[k]
            pinned=survey.read(s["signature_file"])
            require(digest(pinned)==r["signature_sha256"],"signature hash mismatch")
            g,n,v=COORD.split(":")
            path="/".join(quote(x,safe="") for x in [*g.split("."),n,v,r["filename"]])
            artifacts={}
            signatures={"PINNED_CENTRAL":pinned}
            downloads={}
            for label,base in (("GOOGLE",GOOGLE),("CENTRAL",CENTRAL)):
                evidence,data=get(opener,base+path,8*1024*1024)
                downloads[label+"_ARTIFACT"]=evidence
                if data is not None:
                    artifacts[label]=data
                    evidence["matches_qualified_sha256"]=digest(data)==r["artifact_sha256"]
                evidence,sig=get(opener,base+path+".asc",65536)
                downloads[label+"_SIGNATURE"]=evidence
                if sig is not None:
                    signatures[label]=sig
                    evidence["matches_pinned_signature"]=digest(sig)==r["signature_sha256"]
            pairs=[]
            for alabel,data in artifacts.items():
                for slabel,sig in signatures.items():
                    ap=root/"artifact.bin"
                    sp=root/"signature.asc"
                    ap.write_bytes(data)
                    sp.write_bytes(sig)
                    status,details=verify(home,ring,sp,ap,{FP},{FP})
                    pairs.append({"artifact_origin":alabel,"signature_origin":slabel,"artifact_sha256":digest(data),"signature_sha256":digest(sig),"status":status,**details})
            results.append({"coordinate":COORD,"filename":r["filename"],"qualified_sha256":r["artifact_sha256"],"prior_signature_source":s["effective_url"],"prior_artifact_source":r["source"],"downloads":downloads,"pairs":pairs,"publisher_authentication":"NOT_ESTABLISHED","alternative_bytes_accepted":False})
            print("CROSS_REPOSITORY_DIAGNOSIS|"+r["filename"]+"|"+json.dumps(results[-1],sort_keys=True),flush=True)
    (args.report/"cross-repository.json").write_text(json.dumps(results,indent=2)+"\n")
    ledger=[]
    for r in records:
        status=r["status"]
        if status=="CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED":
            gate="PUBLISHER_IDENTITY_PENDING"
        elif status=="SIGNATURE_NOT_QUALIFIED":
            gate="BLOCK_INVALID_SIGNATURE"
        elif status=="SIGNATURE_NOT_FOUND":
            gate="BLOCK_MISSING_SIGNATURE"
        elif status=="VALID_SIGNATURE_LIFECYCLE_BLOCKED":
            gate="BLOCK_REVOKED_KEY" if "REVKEYSIG" in r["status_codes"] else "BLOCK_EXPIRED_KEY"
        else:
            gate="BLOCK_UNAPPROVED_HASH"
        ledger.append({"coordinate":r["coordinate"],"filename":r["filename"],"artifact_sha256":r["artifact_sha256"],"signature_status":status,"gate":gate,"publisher_authenticated":False,"accepted":False})
    (args.report/"trust-ledger.json").write_text(json.dumps(ledger,indent=2)+"\n")
    print("TRUST_LEDGER_IDENTITIES=401/401")
    print("TRUST_LEDGER_GATES="+repr(dict(Counter(r["gate"] for r in ledger))))
    print("TRUST_LEDGER_ACCEPTED=0")
    print("CROSS_REPOSITORY_DIAGNOSIS_COMPLETE")
    print("FINAL_TRUST_GATE=BLOCKED")
    # Report-generation success only; no trust or production acceptance.
    return 0

if __name__=="__main__":
    raise SystemExit(main())
