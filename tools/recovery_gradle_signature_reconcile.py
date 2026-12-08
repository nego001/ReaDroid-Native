#!/usr/bin/env python3
"""Reconcile exact signature survey evidence and discover untrusted public-key candidates."""
import argparse
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from recovery_gradle_signature_survey import inspect_packet

ARCHIVES=[
 (16171040317,"c3f2aabdd5232a60cbb4c4914a07e8272ac291fea141c872424f6cc8fe1ec66e"),
 (16169333185,"ed4ae4e37fe7978a9a73baa9ed7a4d0359a301c7849192915e1aaf6825b362ed"),
 (16169911907,"4a7a1d35e8192681963e3d7119f054d1932206764df3df1763e3f58ccbe26cb3"),
 (16170052304,"fe87a0486e7ac5596685788f0d389526f5f823f29155384edee9c2ef2aa82fb5"),
 (16168456375,"f28ebb853e702bf9e6c4c238f697124c98c7d9427a03c366126bddc38c037a53"),
 (16166554681,"de776f08af59eaaac1a88fb144787364fe0fb7e65762e248ba609c80e8a7fa15"),
]

def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def open_archive(root,id,expected):
    raw=(root/f"{id}.zip").read_bytes()
    require(digest(raw)==expected,"archive digest mismatch")
    z=zipfile.ZipFile(io.BytesIO(raw))
    require(len(z.namelist())==len(set(z.namelist())) and z.testzip() is None,"archive structure or CRC mismatch")
    require(all(not n.startswith("/") and ".." not in Path(n).parts and "\\" not in n for n in z.namelist()),"unsafe archive member")
    return z

def reconcile(root):
    archives=[open_archive(root,*a) for a in ARCHIVES]
    entries=json.loads(archives[4].read("audit.json"))["verification_entries"]
    expected={(r["coordinate"],r["filename"]):r["sha256"] for r in entries}
    prov=list(csv.DictReader(io.StringIO(archives[5].read("provenance.tsv").decode()),delimiter="\t"))
    require(len(entries)==len(expected)==len(prov)==401,"unexpected evidence count")
    require({(r["coordinate"],r["filename"]):r["download_sha256"] for r in prov}==expected,"provenance mismatch")
    require(all(r["expected_sha256"]==r["download_sha256"] and r["status"] in ("HISTORICAL_MATCH","BYTE_MATCH") for r in prov),"unqualified provenance")
    merged=[]
    claims=defaultdict(list)
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home,0o700)
        for shard,z in enumerate(archives[:4]):
            rows=[json.loads(x) for x in z.read("signatures.jsonl").splitlines()]
            selected=sorted(expected)[shard::4]
            require([(r["coordinate"],r["filename"]) for r in rows]==selected,"shard scope mismatch")
            names={"signatures.jsonl","survey.log"}
            for idx,r in enumerate(rows):
                k=(r["coordinate"],r["filename"])
                require(r["artifact_sha256"]==expected[k],"artifact hash mismatch")
                require(r["cryptographic_verification"]=="NOT_PERFORMED" and r["publisher_identity"]=="NOT_ESTABLISHED","unexpected trust claim")
                if r["status"]=="SIGNATURE_PACKET":
                    name=f"{idx:03d}.asc"
                    require(r["signature_file"]==name and name not in names,"unexpected signature file")
                    raw=z.read(name)
                    require(0<len(raw)<=65536 and digest(raw)==r["signature_sha256"],"signature digest mismatch")
                    status,fps,ids=inspect_packet(raw,home)
                    require(status=="SIGNATURE_PACKET" and fps==r["claimed_issuer_fingerprints"] and ids==r["claimed_issuer_keyids"],"packet claims mismatch")
                    names.add(name)
                    for fp in fps:
                        require(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}",fp),"invalid fingerprint")
                        claims[fp].append({"coordinate":k[0],"filename":k[1]})
                else:
                    require(r["status"]=="NOT_FOUND" and r["signature_file"] is None and r["signature_sha256"] is None and not r["claimed_issuer_fingerprints"] and not r["claimed_issuer_keyids"],"unexpected missing signature record")
                merged.append(dict(r,shard=shard,artifact_archive_id=ARCHIVES[shard][0]))
            require(set(z.namelist())==names,"unexpected archive members")
    require(len(merged)==401 and {(r["coordinate"],r["filename"]):r["artifact_sha256"] for r in merged}==expected,"merged identity mismatch")
    counts=Counter(r["status"] for r in merged)
    require(counts=={"SIGNATURE_PACKET":370,"NOT_FOUND":31},"survey count mismatch")
    require(len(claims)==32 and sum(not r["claimed_issuer_fingerprints"] for r in merged if r["status"]=="SIGNATURE_PACKET")==96,"issuer coverage mismatch")
    return merged,claims

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise urllib.error.URLError("unexpected key lookup redirect")

def inspect_key(raw,home,fp):
    result=subprocess.run(["gpg","--no-options","--batch","--no-tty","--homedir",home,
                           "--no-auto-key-retrieve","--with-colons","--import-options","show-only",
                           "--dry-run","--import"],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    lines=[line.split(":") for line in result.stdout.decode("utf-8",errors="replace").splitlines()]
    primary=[]
    fingerprints=[]
    previous=""
    for line in lines:
        if line[0] in ("pub","sub"):
            previous=line[0]
        elif line[0]=="fpr" and len(line)>9:
            fingerprints.append(line[9])
            if previous=="pub":
                primary.append(line[9])
            previous=""
    if result.returncode!=0 or len(primary)!=1 or fp not in fingerprints:
        return "KEY_IDENTITY_UNCONFIRMED",primary,fingerprints
    return "UNTRUSTED_KEY_CANDIDATE",primary,fingerprints

def discover(claims,output):
    opener=urllib.request.build_opener(NoRedirect())
    keys=output/"keys"
    keys.mkdir()
    results=[]
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home,0o700)
        for fp,scope in sorted(claims.items()):
            row={"claimed_fingerprint":fp,"claims":len(scope),"coordinates":sorted({r["coordinate"] for r in scope}),
                 "publisher_identity":"NOT_ESTABLISHED","signature_verification":"NOT_PERFORMED"}
            for url in ("https://keys.openpgp.org/vks/v1/by-fingerprint/"+fp,
                        "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x"+fp):
                time.sleep(.35)
                try:
                    req=urllib.request.Request(url,headers={"User-Agent":"NegrecoDroid-Key-Discovery/1.0","Accept-Encoding":"identity"})
                    with opener.open(req,timeout=15) as response:
                        raw=response.read(2*1024*1024+1)
                        require(response.status==200 and 0<len(raw)<=2*1024*1024,"key response size or status")
                    status,primary,fingerprints=inspect_key(raw,home,fp)
                    row.update(status=status,source=url,primary_fingerprints=primary,packet_fingerprints=fingerprints,sha256=digest(raw))
                    if status=="UNTRUSTED_KEY_CANDIDATE":
                        (keys/(fp+".asc")).write_bytes(raw)
                        break
                except urllib.error.HTTPError as e:
                    row.update(status=f"HTTP_{e.code}",source=url)
                except (urllib.error.URLError,TimeoutError,OSError,subprocess.TimeoutExpired,ValueError) as e:
                    row.update(status="LOOKUP_OR_PARSE_ERROR",source=url,error=type(e).__name__)
            results.append(row)
            print("KEY_DISCOVERY|"+fp+"|"+row["status"],flush=True)
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    merged,claims=reconcile(args.archives)
    (args.output/"signature-inventory.json").write_text(json.dumps(merged,indent=2)+"\n")
    (args.output/"issuer-claims.json").write_text(json.dumps(claims,indent=2)+"\n")
    print("SIGNATURE_EVIDENCE_RECONCILED=401/401")
    print("SIGNATURE_PACKETS_RECHECKED=370/370")
    print("COMPLETE_CLAIMED_FINGERPRINTS=32")
    print("SIGNATURES_WITHOUT_COMPLETE_FINGERPRINT=96")
    results=discover(claims,args.output)
    (args.output/"key-candidates.json").write_text(json.dumps(results,indent=2)+"\n")
    print("KEY_DISCOVERY_RESULTS="+repr(dict(Counter(r["status"] for r in results))))
    print("PUBLISHER_AUTHENTICATION=NOT_ESTABLISHED")
    print("CRYPTOGRAPHIC_SIGNATURE_VERIFICATION=NOT_PERFORMED")
    # Survey completion is not trust approval; missing candidate keys remain unresolved.
    return 0

if __name__=="__main__":
    raise SystemExit(main())
