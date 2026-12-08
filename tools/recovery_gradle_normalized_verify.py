#!/usr/bin/env python3
"""Verify detached signatures over exact repository bytes with untrusted candidate keys.

Cryptographic validity is not publisher authentication. No downloaded code is executed.
gpgv treats the provided keyring as trusted for its own verification operation; this
laboratory makes no such trust assignment and records expiry/revocation policy as pending.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote
from recovery_gradle_signature_reconcile import ARCHIVES, open_archive, require, digest, inspect_key, reconcile
from recovery_gradle_upstream_sidecars import RedirectGuard, repositories
from recovery_gradle_key_normalization import FAILED_ARCHIVES, identities, gpg

KEY_ARCHIVE=(16173027401,"e2da560a609c69e6e47d42fa872fb7e9a6620de52cffdfc6355bf365642f74bc")
MAX_BYTES=512*1024*1024
MAX_SECONDS=120

def fetch_exact(opener,coord,name,expected,destination,blocked):
    g,n,v=coord.split(":")
    parts=[*g.split("."),n,v,name]
    require(all(x and x not in (".","..") and "/" not in x and "\\" not in x for x in parts),"unsafe artifact path")
    path="/".join(quote(x,safe="") for x in parts)
    errors=[]
    for base in repositories(g,n):
        if base in blocked:
            errors.append("DEFERRED_RATE_LIMIT")
            continue
        url=base+path
        time.sleep(.35)
        try:
            req=urllib.request.Request(url,headers={"User-Agent":"NegrecoDroid-Signature-Verification/1.0","Accept-Encoding":"identity"})
            with opener.open(req,timeout=20) as response,destination.open("wb") as out:
                if response.status!=200:
                    return "UNEXPECTED_HTTP",url,0
                h=hashlib.sha256()
                total=0
                deadline=time.monotonic()+MAX_SECONDS
                while True:
                    chunk=response.read(65536)
                    if not chunk:
                        break
                    total+=len(chunk)
                    if total>MAX_BYTES or time.monotonic()>deadline:
                        return "RESOURCE_LIMIT",response.geturl(),total
                    out.write(chunk)
                    h.update(chunk)
                return ("BYTE_MATCH" if h.hexdigest()==expected else "BYTE_MISMATCH"),response.geturl(),total
        except urllib.error.HTTPError as exc:
            if exc.code==429:
                blocked.add(base)
            errors.append("HTTP_"+str(exc.code))
        except (urllib.error.URLError,TimeoutError,OSError):
            errors.append("FETCH_ERROR")
    return "FETCH_UNRESOLVED:"+",".join(errors),"",0

def verify(home,keyring,sig,data,allowed_signers,allowed_primary):
    result=subprocess.run(["gpgv","--homedir",str(home),"--keyring",str(keyring),"--status-fd","1",str(sig),str(data)],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
    statuses=[line[len("[GNUPG:] "):].split() for line in result.stdout.decode("utf-8",errors="replace").splitlines() if line.startswith("[GNUPG:] ")]
    valid=[x for x in statuses if x and x[0]=="VALIDSIG"]
    codes=[x[0] for x in statuses if x]
    report={"exit_code":result.returncode,"status_codes":codes,"validsig":valid,
            "publisher_identity":"NOT_ESTABLISHED","key_lifecycle_policy":"NOT_EVALUATED"}
    bad={"BADSIG","ERRSIG","NO_PUBKEY","NODATA","FAILURE","EXPSIG","EXPKEYSIG","REVKEYSIG","KEYREVOKED","KEYEXPIRED","SIGEXPIRED"}
    lifecycle={"EXPSIG","EXPKEYSIG","REVKEYSIG","KEYREVOKED","KEYEXPIRED","SIGEXPIRED"}
    if len(valid)!=1 or (bad-lifecycle).intersection(codes):
        return "SIGNATURE_NOT_QUALIFIED",report
    fields=valid[0]
    # VALIDSIG fingerprint date timestamp expire version reserved pubkey hash class primary-fpr.
    if len(fields)<10:
        return "MALFORMED_VALID_STATUS",report
    signer=fields[1].upper()
    primary=(fields[10] if len(fields)>10 else signer).upper()
    report.update(signer_fingerprint=signer,primary_fingerprint=primary,
                  public_key_algorithm=fields[7],hash_algorithm=fields[8],signature_class=fields[9],
                  creation_timestamp=fields[3],expiration_timestamp=fields[4])
    if signer not in allowed_signers or primary not in allowed_primary:
        return "SIGNER_MISMATCH",report
    if lifecycle.intersection(codes):
        return "VALID_SIGNATURE_LIFECYCLE_BLOCKED",report
    if result.returncode:
        return "SIGNATURE_NOT_QUALIFIED",report
    if fields[8] not in ("8","9","10","11","12","14"):
        return "VALID_SIGNATURE_WEAK_OR_UNREVIEWED_HASH",report
    return "CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED",report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--shard",type=int,choices=range(4),required=True)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    inventory,claims=reconcile(args.archives)
    keyzip=open_archive(args.archives,*KEY_ARCHIVE)
    candidates=json.loads(keyzip.read("normalized-candidates.json"))
    missing=set()
    for shard,a in enumerate(FAILED_ARCHIVES):
        old=open_archive(args.archives,*a)
        rows=[json.loads(x) for x in old.read("verification.jsonl").splitlines()]
        expected=[r for r in inventory if r["shard"]==shard]
        require(len(rows)==len(expected),"previous shard length mismatch")
        for r,past in zip(expected,rows):
            require(all(r[k]==past[k] for k in ("coordinate","filename","artifact_sha256","signature_sha256","claimed_issuer_fingerprints","claimed_issuer_keyids")),"previous evidence mismatch")
            if past["status"]=="CANDIDATE_KEY_MISSING_OR_AMBIGUOUS":
                missing.update(past["claimed_issuer_keyids"])
    require(len(missing)==28 and len(candidates)==60 and {r["claim"] for r in candidates}==set(claims)|missing,"candidate scope mismatch")
    require(set(keyzip.namelist())=={"normalized-candidates.json","normalization.log"}|{"normalized/"+r["claim"]+".gpg" for r in candidates},"unexpected key archive members")
    by_signer=defaultdict(list)
    counts=Counter()
    opener=urllib.request.build_opener(RedirectGuard())
    blocked=set()
    with tempfile.TemporaryDirectory() as scratch:
        root=Path(scratch)
        home=root/"gnupg"
        home.mkdir(mode=0o700)
        for row in candidates:
            claim=row["claim"]
            require(re.fullmatch(r"[0-9A-F]{16}|[0-9A-F]{40}|[0-9A-F]{64}",claim) is not None,"invalid claim")
            require(row["status"]=="NORMALIZED_UNTRUSTED_CANDIDATE" and row["publisher_identity"]=="NOT_ESTABLISHED","unexpected trust assignment")
            raw=keyzip.read("normalized/"+claim+".gpg")
            require(digest(raw)==row["normalized_sha256"],"normalized key bytes mismatch")
            listed=gpg(home,"--with-colons","--import-options","show-only","--dry-run","--import",data=raw)
            primary,fps=identities(listed.stdout)
            require(listed.returncode==0 and primary==[row["primary_candidate"]] and set(fps)==set(row["imported_fingerprints"]),"normalized key identity mismatch")
            match=[f for f in fps if f==claim or (len(claim)==16 and f.endswith(claim))]
            require(match==[row["signer_candidate"]],"candidate claim mismatch")
            ring=root/(claim+".gpg")
            ring.write_bytes(raw)
            for signer in fps:
                by_signer[signer].append((ring,primary[0]))
        shardzip=open_archive(args.archives,*ARCHIVES[args.shard])
        selected=[r for r in inventory if r["shard"]==args.shard]
        with (args.report/"verification.jsonl").open("w",encoding="utf-8") as out:
            for row in selected:
                record={k:row[k] for k in ("coordinate","filename","artifact_sha256","signature_sha256","claimed_issuer_fingerprints","claimed_issuer_keyids")}
                record.update(publisher_identity="NOT_ESTABLISHED",key_lifecycle_policy="NOT_EVALUATED")
                if row["status"]=="NOT_FOUND":
                    status="SIGNATURE_NOT_FOUND"
                else:
                    fps=set(row["claimed_issuer_fingerprints"])
                    if not fps:
                        fps={f for f in by_signer if any(f.endswith(k) for k in row["claimed_issuer_keyids"])}
                    matches={f for f in fps if f in by_signer}
                    primaries={p for f in matches for _,p in by_signer[f]}
                    if len(matches)!=1 or len(primaries)!=1:
                        status="CANDIDATE_KEY_MISSING_OR_AMBIGUOUS"
                    else:
                        signer=next(iter(matches))
                        preferred=[x for x in by_signer[signer] if x[0].stem==signer or x[0].stem==signer[-16:]]
                        ring=sorted(preferred or by_signer[signer],key=lambda x:str(x[0]))[0][0]
                        record["normalized_key_claim"]=ring.stem
                        sig=root/"signature.asc"
                        data=root/"artifact.bin"
                        raw=shardzip.read(row["signature_file"])
                        require(digest(raw)==row["signature_sha256"],"signature changed")
                        sig.write_bytes(raw)
                        outcome,url,size=fetch_exact(opener,row["coordinate"],row["filename"],row["artifact_sha256"],data,blocked)
                        record.update(byte_verification=outcome,source=url,bytes=size)
                        if outcome=="BYTE_MATCH":
                            try:
                                status,detail=verify(home,ring,sig,data,matches,primaries)
                                record.update(detail)
                            except subprocess.TimeoutExpired:
                                status="VERIFICATION_TIMEOUT"
                        else:
                            status=outcome
                        data.unlink(missing_ok=True)
                        sig.unlink(missing_ok=True)
                record["status"]=status
                out.write(json.dumps(record,sort_keys=True)+"\n")
                out.flush()
                counts[status]+=1
                print("CRYPTO_VERIFY|"+row["coordinate"]+"|"+row["filename"]+"|"+status,flush=True)
    print("NORMALIZED_CRYPTO_SHARD="+str(args.shard))
    print("NORMALIZED_CRYPTO_RESULTS="+repr(dict(counts)))
    print("NORMALIZED_CRYPTO_SCOPE="+str(len(selected)))
    print("PUBLISHER_AUTHENTICATION=NOT_ESTABLISHED")
    # Missing keys/signatures are explicit unresolved states. Any unexpected byte or
    # verification failure blocks this laboratory, not just final publisher trust.
    return 0 if set(counts)<={"SIGNATURE_NOT_FOUND","CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED"} else 1

if __name__=="__main__":
    raise SystemExit(main())
