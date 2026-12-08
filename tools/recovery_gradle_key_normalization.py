#!/usr/bin/env python3
"""Discover and normalize public keys without trusting their claimed publisher identity."""
import argparse
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive, require, digest, reconcile, NoRedirect

KEY_ARCHIVE=(16173431055,"b255b9f075b1391882c225229415ea70bad1df0e2f9a65395e4c83ff64a205b9")
FAILED_ARCHIVES=[
 (16172377638,"9811c7dac2815948809239610929d2c3c416a62c9627edb37ce3f9fc8ac7638d"),
 (16172664131,"ef93f708109a59f3debc7ac281f73ba91182c1271d857a1ca9e92f62cfb67a02"),
 (16172731788,"2390c9c156352e7ec4936c6fa5e372a0a1310bd02dfe52578686986f71e742c7"),
 (16173071504,"5e74c26ba3e70a261a1c25b76b314a6850b685d8206d3d1b80e841204d56f5a6"),
]

def gpg(home,*args,data=None):
    return subprocess.run(["gpg","--no-options","--batch","--no-tty","--homedir",str(home),
                           "--no-auto-key-retrieve",*args],input=data,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,timeout=30)

def identities(output):
    primary=[]
    fingerprints=[]
    prev=""
    for line in output.decode("utf-8",errors="replace").splitlines():
        fields=line.split(":")
        if fields[0] in ("pub","sub"):
            prev=fields[0]
        elif fields[0]=="fpr" and len(fields)>9:
            fp=fields[9].upper()
            require(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}",fp) is not None,"invalid fingerprint")
            fingerprints.append(fp)
            if prev=="pub":
                primary.append(fp)
            prev=""
    return primary,fingerprints

def normalize(raw,claim):
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp,0o700)
        shown=gpg(tmp,"--with-colons","--import-options","show-only","--dry-run","--import",data=raw)
        before_primary,before=identities(shown.stdout)
        matches=[fp for fp in before if fp==claim or (len(claim)==16 and fp.endswith(claim))]
        if shown.returncode or len(before_primary)!=1 or len(matches)!=1:
            return "AMBIGUOUS_OR_UNPARSEABLE",{},None
        imported=gpg(tmp,"--import",data=raw)
        listed=gpg(tmp,"--with-colons","--fingerprint","--fingerprint","--list-keys")
        after_primary,after=identities(listed.stdout)
        detail={"claimed_identifier":claim,"signer_candidate":matches[0],
                "primary_candidate":before_primary[0],"packet_fingerprints":before,
                "imported_fingerprints":after,"import_exit":imported.returncode,
                "publisher_identity":"NOT_ESTABLISHED"}
        if imported.returncode or listed.returncode or after_primary!=before_primary or matches[0] not in after:
            return "KEY_IMPORT_INCOMPLETE",detail,None
        exported=gpg(tmp,"--export",before_primary[0])
        if exported.returncode or not exported.stdout:
            return "KEY_EXPORT_FAILED",detail,None
        check=gpg(tmp,"--with-colons","--import-options","show-only","--dry-run","--import",data=exported.stdout)
        p,f=identities(check.stdout)
        if check.returncode or p!=after_primary or set(f)!=set(after):
            return "KEY_EXPORT_IDENTITY_MISMATCH",detail,None
        detail["normalized_sha256"]=digest(exported.stdout)
        return "NORMALIZED_UNTRUSTED_CANDIDATE",detail,exported.stdout

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    inventory,claims=reconcile(args.archives)
    previous=open_archive(args.archives,*KEY_ARCHIVE)
    require(json.loads(previous.read("signature-inventory.json"))==inventory,"inventory mismatch")
    source={ (r["coordinate"],r["filename"]):r for r in inventory }
    failures=[]
    for shard,item in enumerate(FAILED_ARCHIVES):
        z=open_archive(args.archives,*item)
        rows=[json.loads(x) for x in z.read("verification.jsonl").splitlines()]
        expected=[r for r in inventory if r["shard"]==shard]
        require([(r["coordinate"],r["filename"]) for r in rows]==[(r["coordinate"],r["filename"]) for r in expected],"verification shard mismatch")
        for r in rows:
            old=source[(r["coordinate"],r["filename"])]
            require(all(r[k]==old[k] for k in ("artifact_sha256","signature_sha256","claimed_issuer_fingerprints","claimed_issuer_keyids")),"verification evidence mismatch")
        failures.extend(rows)
    counts=Counter(r["status"] for r in failures)
    require(counts=={"SIGNATURE_NOT_QUALIFIED":224,"CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED":56,
                     "VALID_SIGNATURE_WEAK_OR_UNREVIEWED_HASH":2,"CANDIDATE_KEY_MISSING_OR_AMBIGUOUS":88,
                     "SIGNATURE_NOT_FOUND":31},"unexpected prior results")
    require(sum("NO_PUBKEY" in r.get("status_codes",[]) for r in failures)==213,"unexpected missing public key count")
    missing=defaultdict(list)
    for r in failures:
        if r["status"]=="CANDIDATE_KEY_MISSING_OR_AMBIGUOUS":
            require(len(r["claimed_issuer_keyids"])==1,"ambiguous key ID")
            k=r["claimed_issuer_keyids"][0]
            require(re.fullmatch("[0-9A-F]{16}",k) is not None,"invalid long key ID")
            missing[k].append(r["coordinate"])
    require(len(missing)==28,"unexpected missing identifier count")
    output=args.output/"normalized"
    output.mkdir()
    opener=urllib.request.build_opener(NoRedirect())
    results=[]
    for claim in sorted(set(claims)|set(missing)):
        attempts=[]
        # A long ID may collide. A match only selects a candidate for later
        # mathematical verification; it never authorizes a publisher.
        url="https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x"+claim
        sources=[(url,None)]
        if claim in claims:
            sources.append(("PINNED_PRIOR_CANDIDATE",previous.read("keys/"+claim+".asc")))
        row={"claim":claim,"claim_type":"FINGERPRINT" if claim in claims else "LONG_KEY_ID",
             "publisher_identity":"NOT_ESTABLISHED","status":"UNRESOLVED"}
        for location,raw in sources:
            try:
                if raw is None:
                    time.sleep(.35)
                    req=urllib.request.Request(location,headers={"User-Agent":"NegrecoDroid-KeyNormalization/1.0","Accept-Encoding":"identity"})
                    with opener.open(req,timeout=20) as response:
                        raw=response.read(2*1024*1024+1)
                        require(response.status==200 and 0<len(raw)<=2*1024*1024,"invalid key response")
                status,detail,normalized=normalize(raw,claim)
                attempts.append({"source":location,"status":status,"raw_sha256":digest(raw),**detail})
                if normalized:
                    (output/(claim+".gpg")).write_bytes(normalized)
                    row.update(status=status,source=location,**detail)
                    break
            except (urllib.error.URLError,TimeoutError,OSError,ValueError,subprocess.TimeoutExpired) as exc:
                attempts.append({"source":location,"status":"LOOKUP_OR_IMPORT_ERROR","error":type(exc).__name__})
        row["attempts"]=attempts
        results.append(row)
        print("KEY_NORMALIZATION|"+claim+"|"+row["status"],flush=True)
    (args.output/"normalized-candidates.json").write_text(json.dumps(results,indent=2)+"\n")
    print("KEY_NORMALIZATION_SCOPE="+str(len(results)))
    print("KEY_NORMALIZATION_RESULTS="+repr(dict(Counter(r["status"] for r in results))))
    print("PUBLISHER_AUTHENTICATION=NOT_ESTABLISHED")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
