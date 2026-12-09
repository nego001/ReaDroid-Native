#!/usr/bin/env python3
"""Reconcile evidence and enforce a fail-closed candidate release gate."""
import argparse
import copy
import json
import re
from collections import Counter
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive, require, digest

ARCHIVES=[
 (16197104118,"aa8b5b7c60b802baefa0a82d324b2eeedcc9ed3a2c2ede2b32d2eae8b8611ce2"),
 (16239711917,"8b744939d7ac60d7eceb9e460ec886e6799549b7138e580336ecb879c7608bd0"),
 (16239359168,"57a34cc2fb120fc12240fa657733464cf49f8db7c0eef7ace1c9d834ce76cf7f"),
 (16240107980,"071e4bd84a12b9f64e8bebb5cde1088dc9e2143d4193ffbbc722c62dcfff15b9"),
 (16242258417,"685b284b569651904425062e75684032eb35a1fd294faa45e9afcec84c96316a")]
GATES={"PUBLISHER_IDENTITY_PENDING":174,"BLOCK_EXPIRED_KEY":139,"BLOCK_UNAPPROVED_HASH":55,"BLOCK_MISSING_SIGNATURE":31}
def index(rows,field):
    out={}
    for r in rows:
        k=(r["coordinate"],r["filename"])
        require(k not in out and len(k[0].split(":"))==3 and re.fullmatch(r"[0-9a-f]{64}",r[field]),"invalid identity")
        out[k]=r
    return out

def reconcile(entries,ledger,eligible,blocked,google):
    a=index(entries,"sha256")
    b=index(ledger,"artifact_sha256")
    c=index(eligible,"sha256")
    d=index(blocked,"sha256")
    e=index(google,"sha256")
    require(len(a)==399 and a.keys()==b.keys(),"ledger coverage mismatch")
    require(not c.keys()&d.keys() and c.keys()|d.keys()==a.keys(),"lifecycle partition mismatch")
    require(len(c)==174 and len(d)==225 and len(e)==124 and e.keys()<=d.keys(),"scope mismatch")
    require(Counter(r["gate"] for r in ledger)==GATES,"gate counts changed")
    report=[]
    for k,r in sorted(a.items()):
        l=b[k]
        q=c[k] if k in c else d[k]
        require(r["sha256"]==l["artifact_sha256"]==q["sha256"],"evidence digest mismatch")
        require(all(x["accepted"] is False and x["publisher_authenticated"] is False for x in (l,q)),"unapproved acceptance")
        require(q["historical_authorization"]=="NOT_ESTABLISHED","unexpected authorization")
        if k in c:
            require(l["gate"]=="PUBLISHER_IDENTITY_PENDING" and q["lifecycle_status"]==["WITHIN_RECORDED_INTERVAL"],"eligible lifecycle mismatch")
        else:
            require(l["gate"]==q["gate"],"blocker changed")
        official=q.get("reference_status","NOT_REVIEWED")
        if k in e:
            g=e[k]
            require(g["sha256"]==r["sha256"] and g["gate"]==q["gate"]=="BLOCK_EXPIRED_KEY","Google scope mismatch")
            require(g["primary_fingerprint"]==q["primary_fingerprint"] and g["signer_fingerprint"]==q["signer_fingerprint"],"subkey mismatch")
            require(g["signature_creation_timestamp"]==q["signature_creation_timestamp"],"timestamp mismatch")
            require(g["renewal_status"]=="OFFICIAL_SUBKEY_STILL_EXPIRED" and g["prior_subkey"]==g["official_subkey"],"renewal evidence changed")
            require(g["accepted"] is False and g["publisher_authenticated"] is False,"unexpected Google acceptance")
            official="OFFICIAL_PRIMARY_AND_HISTORICAL_SUBKEY_MATCH_LINUX_SCOPE"
        report.append({"coordinate":k[0],"filename":k[1],"sha256":r["sha256"],"original_gate":l["gate"],
                       "reference_status":official,"lifecycle_status":q["lifecycle_status"],
                       "historical_authorization":"NOT_ESTABLISHED","release_accepted":False})
    require(Counter(r["reference_status"] for r in report)=={"OFFICIAL_PRIMARY_KEY_MATCH":29,"OFFICIAL_FINGERPRINT_MATCH":19,"OFFICIAL_PRIMARY_AND_HISTORICAL_SUBKEY_MATCH_LINUX_SCOPE":124,"NOT_REVIEWED":227},"reference coverage changed")
    return report

def negative_controls(inputs):
    cases=[
      ("changed_digest",0,lambda a:a[0].update(sha256="0"*64)),
      ("missing_identity",1,lambda a:a.pop()),
      ("duplicate_identity",2,lambda a:a.append(copy.deepcopy(a[0]))),
      ("forged_acceptance",1,lambda a:a[0].update(accepted=True)),
      ("forged_authorization",2,lambda a:a[0].update(historical_authorization="ESTABLISHED")),
      ("waived_blocker",3,lambda a:a[0].update(gate="PUBLISHER_IDENTITY_PENDING")),
      ("false_renewal",4,lambda a:a[0].update(renewal_status="RENEWED")),
      ("wrong_signer",4,lambda a:a[0].update(signer_fingerprint="0"*40)),
      ("changed_timestamp",4,lambda a:a[0].update(signature_creation_timestamp=0))]
    for label,i,mutate in cases:
        changed=copy.deepcopy(inputs)
        mutate(changed[i])
        try: reconcile(*changed)
        except ValueError: print("POLICY_NEGATIVE_PASS|"+label)
        else: raise ValueError("negative control accepted: "+label)
    return len(cases)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--enforce",action="store_true")
    args=p.parse_args()
    z=[open_archive(args.archives,*a) for a in ARCHIVES]
    renewal=json.loads(z[4].read("renewal.json"))
    require(digest(z[4].read("google-linux-signing-key.pub"))==renewal["source_sha256"],"official key changed")
    inputs=[json.loads(z[0].read("delta.json"))["verification_entries"],json.loads(z[1].read("trust-ledger.json")),
            json.loads(z[2].read("publisher-lifecycle.json")),json.loads(z[3].read("blocked-lifecycle.json"))["blocked"],renewal["results"]]
    report=reconcile(*inputs)
    args.report.mkdir(parents=True,exist_ok=True)
    (args.report/"release-gate.json").write_text(json.dumps({"rows":report,"release_accepted":0,"status":"BLOCKED"},indent=2)+"\n")
    print("POLICY_EVIDENCE_SCOPE=399/399")
    print("POLICY_NEGATIVE_CONTROLS="+str(negative_controls(inputs))+"/9")
    print("RELEASE_ACCEPTED=0")
    print("FINAL_TRUST_GATE=BLOCKED")
    return 42 if args.enforce else 0
if __name__=="__main__":
    raise SystemExit(main())
