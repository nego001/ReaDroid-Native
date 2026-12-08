#!/usr/bin/env python3
"""Discover detached OpenPGP signatures and issuer claims, without assigning publisher trust."""
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from recovery_gradle_upstream_sidecars import RedirectGuard, repositories

def signature(opener,bases,path,blocked):
    outcomes=[]
    for base in bases:
        if base in blocked:
            outcomes.append("DEFERRED_RATE_LIMIT")
            continue
        url=base+path+".asc"
        time.sleep(.35)
        try:
            req=urllib.request.Request(url,headers={"User-Agent":"NegrecoDroid-Signature-Survey/1.0","Accept-Encoding":"identity"})
            with opener.open(req,timeout=20) as response:
                raw=response.read(65537)
                if response.status!=200 or not raw or len(raw)>65536:
                    return "INVALID_RESPONSE",url,response.geturl(),b""
                return "AVAILABLE",url,response.geturl(),raw
        except urllib.error.HTTPError as exc:
            if exc.code==429:
                blocked.add(base)
            outcomes.append("NOT_FOUND" if exc.code==404 else f"HTTP_{exc.code}")
        except (urllib.error.URLError,TimeoutError,OSError):
            outcomes.append("FETCH_ERROR")
    return ("NOT_FOUND" if outcomes and all(x=="NOT_FOUND" for x in outcomes) else "UNRESOLVED:"+",".join(outcomes)),bases[0]+path+".asc","",b""

def inspect_packet(raw,home):
    # No key retrieval, imports, trust assignment or signature verification in this survey.
    result=subprocess.run(["gpg","--no-options","--batch","--no-tty","--homedir",home,
                           "--no-auto-key-retrieve","--list-packets"],
                          input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    output=result.stdout.decode("utf-8",errors="replace")
    if result.returncode!=0 or ":signature packet:" not in output:
        return "INVALID_PACKET",[],[]
    fingerprints=sorted(set(x.upper() for x in re.findall(r"issuer fpr v[0-9]+ ([0-9A-Fa-f]{40,64})",output)))
    keyids=sorted(set(x.upper() for x in re.findall(r"(?:issuer key ID |keyid )([0-9A-Fa-f]{16})",output)))
    return "SIGNATURE_PACKET",fingerprints,keyids

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("audit",type=Path)
    p.add_argument("provenance",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--shard",type=int,required=True,choices=range(4))
    args=p.parse_args()
    entries=json.loads(args.audit.read_text())["verification_entries"]
    with args.provenance.open(newline="",encoding="utf-8") as f:
        rows=list(csv.DictReader(f,delimiter="\t"))
    approved={(r["coordinate"],r["filename"]):r["sha256"] for r in entries}
    if len(entries)!=401 or len(approved)!=401 or len(rows)!=401:
        raise ValueError("unexpected inventory")
    if {(r["coordinate"],r["filename"]):r["download_sha256"] for r in rows}!=approved or any(r["expected_sha256"]!=r["download_sha256"] or r["status"] not in ("HISTORICAL_MATCH","BYTE_MATCH") for r in rows):
        raise ValueError("unqualified repository evidence")
    args.report.mkdir(parents=True,exist_ok=True)
    opener=urllib.request.build_opener(RedirectGuard())
    blocked=set()
    counts=Counter()
    chosen=sorted(approved.items())[args.shard::4]
    with tempfile.TemporaryDirectory() as home, (args.report/"signatures.jsonl").open("w",encoding="utf-8") as out:
        os.chmod(home,0o700)
        for index,((coord,name),digest) in enumerate(chosen):
            g,n,v=coord.split(":")
            parts=[*g.split("."),n,v,name]
            if any(not x or x in (".","..") or "/" in x or "\\" in x for x in parts):
                raise ValueError("unsafe path")
            path="/".join(quote(x,safe="") for x in parts)
            status,url,effective,raw=signature(opener,repositories(g,n),path,blocked)
            fps,ids=[],[]
            sig_hash=None
            if raw:
                sig_hash=hashlib.sha256(raw).hexdigest()
                try:
                    status,fps,ids=inspect_packet(raw,home)
                except subprocess.TimeoutExpired:
                    status="PACKET_TIMEOUT"
                (args.report/f"{index:03d}.asc").write_bytes(raw)
            item={"coordinate":coord,"filename":name,"artifact_sha256":digest,"status":status,
                  "requested_url":url,"effective_url":effective,"signature_sha256":sig_hash,
                  "signature_file":f"{index:03d}.asc" if raw else None,
                  "claimed_issuer_fingerprints":fps,"claimed_issuer_keyids":ids,
                  "cryptographic_verification":"NOT_PERFORMED","publisher_identity":"NOT_ESTABLISHED"}
            out.write(json.dumps(item,sort_keys=True)+"\n")
            out.flush()
            counts[status]+=1
            print("SIGNATURE_SURVEY|"+coord+"|"+name+"|"+status,flush=True)
    print("SIGNATURE_SURVEY_SHARD="+str(args.shard))
    print("SIGNATURE_SURVEY_COUNT="+str(len(chosen)))
    print("SIGNATURE_SURVEY_RESULTS="+repr(dict(counts)))
    print("PUBLISHER_AUTHENTICATION=NOT_ESTABLISHED")
    return 0 if set(counts)<={"SIGNATURE_PACKET","NOT_FOUND"} else 1

if __name__=="__main__":
    raise SystemExit(main())
