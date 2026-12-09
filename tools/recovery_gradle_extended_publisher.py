#!/usr/bin/env python3
"""Extend scoped official references and inspect present key lifecycle metadata.

No key trust, historical authorization, or release approval is inferred.
"""
import argparse
import json
import re
import tempfile
import time
import urllib.request
from collections import Counter,defaultdict
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive,require,digest,NoRedirect
from recovery_gradle_key_normalization import gpg,identities
from recovery_gradle_publisher_reference import reference
from recovery_gradle_trust_diagnosis import RESULTS

REF=(16240150498,"3c9cfc828d8686f0e57e583c2b686f21c1011fdb886c50f5abffc56798fee417")
KEYS=(16173027401,"e2da560a609c69e6e47d42fa872fb7e9a6620de52cffdfc6355bf365642f74bc")
TRUST=(16239711917,"8b744939d7ac60d7eceb9e460ec886e6799549b7138e580336ecb879c7608bd0")
HTTP="0785B3EFF60B1B1BEA94E0BB7C25280EAE63EBE5"
MAVEN=("84789D24DF77A32433CE1F079EB80E92EB2135B1","6BDACA2C0493CCA133B372D09C4F7E9D98B1CC53","FA77DCFEF2EE6EB2DEBEDD2C012579464D01C06A")
COMMONS="D6F1BC78607808EC8E9F69437A8860944FAD5F62"

def key_records(raw,home):
    result=gpg(home,"--with-colons","--import-options","show-only","--dry-run","--import",data=raw)
    require(result.returncode==0,"key parse failed")
    pending=None
    records={}
    for raw_line in result.stdout.splitlines():
        # UID text is irrelevant and can contain non-UTF8 bytes. Parse only ASCII key records.
        if raw_line.split(b":",1)[0] not in (b"pub",b"sub",b"fpr"):
            continue
        f=raw_line.decode("ascii").split(":")
        if f[0] in ("pub","sub"):
            pending={"kind":f[0],"validity":f[1],"created":int(f[5] or 0),"expires":int(f[6] or 0),"capabilities":f[11],"algorithm":f[3],"bits":f[2]}
        elif f[0]=="fpr" and pending is not None:
            require(f[9] not in records,"duplicate fingerprint")
            records[f[9]]=pending
            pending=None
    return records

def classify(record,signature_time,now):
    if record["validity"] in ("r","d","i"):
        return "REVOKED_DISABLED_OR_INVALID"
    if not record["created"] or signature_time<record["created"] or signature_time>now:
        return "TIMESTAMP_OUTSIDE_KEY_INTERVAL"
    if record["expires"] and signature_time>=record["expires"]:
        return "AT_OR_AFTER_RECORDED_EXPIRY"
    if record["expires"] and now>=record["expires"]:
        return "CURRENTLY_EXPIRED"
    return "WITHIN_RECORDED_INTERVAL"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    z=open_archive(args.archives,*REF)
    rows=json.loads(z.read("publisher-scope.json"))
    refs=json.loads(z.read("publisher-reference.json"))
    require(len(rows)==174 and len({(r["coordinate"],r["filename"]) for r in rows})==174,"scope mismatch")
    require(Counter(r["reference_status"] for r in rows)=={"NOT_REVIEWED":138,"OFFICIAL_PRIMARY_KEY_MATCH":17,"OFFICIAL_FINGERPRINT_MATCH":19},"prior result mismatch")
    require(all(not r["accepted"] and not r["publisher_authenticated"] for r in rows),"unexpected acceptance")
    for r in refs:
        name=r["project"]+(".html" if r["project"]=="kotlin" else ".asc")
        require(digest(z.read(name))==r["sha256"],"official evidence changed")
    # Download project-specific KEYS only. Use exact fingerprints and narrow artifact scopes.
    opener=urllib.request.build_opener(NoRedirect())
    sources=[
        ("httpclient","https://downloads.apache.org/httpcomponents/httpclient/KEYS",HTTP),
        ("httpcore","https://downloads.apache.org/httpcomponents/httpcore/KEYS",HTTP),
    ]+[("maven-parent-"+str(i),"https://downloads.apache.org/maven/KEYS",fp) for i,fp in enumerate(MAVEN)]
    fresh=[reference(opener,args.report,label,url,fp,"key") for label,url,fp in sources]
    commons=next(r for r in refs if r["project"]=="commons")
    updated=[]
    for r in rows:
        r=dict(r)
        g,n,v=r["coordinate"].split(":")
        fp=r["primary_fingerprint"]
        matching=[]
        if r["reference_status"]=="NOT_REVIEWED":
            if g=="org.apache.httpcomponents":
                label="httpclient" if n in ("httpclient","httpcomponents-client") else "httpcore" if n in ("httpcore","httpcomponents-core") else None
                matching=[s for s in fresh if s["project"]==label and s["expected_primary_fingerprint"]==fp]
            elif g=="org.apache" and n=="apache":
                matching=[s for s in fresh if s["project"].startswith("maven-parent-") and s["expected_primary_fingerprint"]==fp]
            elif g=="org.apache.commons" and n=="commons-parent" and fp==COMMONS and fp in commons["published_primary_fingerprints"]:
                matching=[commons]
            if matching and matching[0]["status"]=="OFFICIAL_PRIMARY_KEY_MATCH":
                r.update(reference_status="OFFICIAL_PRIMARY_KEY_MATCH",reference_url=matching[0]["url"])
        updated.append(r)
    old={}
    for a in RESULTS:
        for line in open_archive(args.archives,*a).read("verification.jsonl").splitlines():
            r=json.loads(line)
            k=(r["coordinate"],r["filename"])
            require(k not in old,"duplicate verification")
            old[k]=r
    trust=open_archive(args.archives,*TRUST)
    new={(r["coordinate"],r["filename"]):r for r in json.loads(trust.read("new-signatures.json"))}
    keyzip=open_archive(args.archives,*KEYS)
    records=defaultdict(list)
    with tempfile.TemporaryDirectory() as home:
        for row in json.loads(keyzip.read("normalized-candidates.json")):
            raw=keyzip.read("normalized/"+row["claim"]+".gpg")
            require(digest(raw)==row["normalized_sha256"],"candidate key changed")
            for fp,detail in key_records(raw,home).items():
                if detail not in records[fp]:
                    records[fp].append(detail)
        for name in trust.namelist():
            if re.fullmatch(r"[0-9]+\.gpg",name):
                for fp,detail in key_records(trust.read(name),home).items():
                    if detail not in records[fp]:
                        records[fp].append(detail)
    now=int(time.time())
    for r in updated:
        k=(r["coordinate"],r["filename"])
        e=new.get(k) or old[k]
        require(e["artifact_sha256"]==r["sha256"] and e["primary_fingerprint"]==r["primary_fingerprint"] and e["signer_fingerprint"]==r["signer_fingerprint"],"verification identity mismatch")
        t=int(e["creation_timestamp"])
        primary=records[r["primary_fingerprint"]]
        signer=records[r["signer_fingerprint"]]
        states=sorted({classify(d,t,now) for d in primary+signer})
        r.update(signature_creation_timestamp=t,inspected_at=now,primary_key_records=primary,signer_key_records=signer,
                 lifecycle_status=states if primary and signer else ["KEY_METADATA_UNAVAILABLE"],
                 historical_authorization="NOT_ESTABLISHED",publisher_authenticated=False,accepted=False)
    (args.report/"extended-references.json").write_text(json.dumps(fresh,indent=2)+"\n")
    (args.report/"publisher-lifecycle.json").write_text(json.dumps(updated,indent=2)+"\n")
    print("EXTENDED_REFERENCE_RESULTS="+repr(dict(Counter(r["reference_status"] for r in updated))))
    for r in fresh:
        print("EXTENDED_OFFICIAL_REFERENCE|"+r["project"]+"|"+r["status"])
    print("KEY_INTERVAL_RESULTS="+repr(dict(Counter(",".join(r["lifecycle_status"]) for r in updated))))
    print("LIFECYCLE_SCOPE=174/174")
    print("PUBLISHER_ACCEPTED=0")
    print("FINAL_TRUST_GATE=BLOCKED")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
