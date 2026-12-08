#!/usr/bin/env python3
"""Reuse exact corroborated identities; verify new metadata by official repository bytes."""
import argparse
import csv
import json
import urllib.request
from pathlib import Path
from collections import Counter
from urllib.parse import quote
from recovery_gradle_upstream_sidecars import RedirectGuard, repositories
from recovery_gradle_upstream_bytes import fetch

def load(path):
    with path.open(newline="",encoding="utf-8") as f:
        return list(csv.DictReader(f,delimiter="\t"))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("audit",type=Path)
    p.add_argument("sidecars",type=Path)
    p.add_argument("bytes",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    prior={}
    sides=load(args.sidecars)
    direct=load(args.bytes)
    if len(sides)!=394 or len(direct)!=198:
        raise ValueError("historical evidence scope mismatch")
    missing=set()
    for r in sides:
        k=(r["coordinate"],r["filename"])
        if k in prior or k in missing:
            raise ValueError("duplicate historical identity")
        if r["status"]=="MATCH" and r["expected_sha256"]==r["official_sha256"]:
            prior[k]=r["expected_sha256"]
        elif r["status"]=="SIDECAR_NOT_FOUND":
            missing.add(k)
        else:
            raise ValueError("unqualified historical sidecar")
    expected_missing={(r["coordinate"],r["filename"]):r["expected_sha256"] for r in sides if r["status"]=="SIDECAR_NOT_FOUND"}
    for r in direct:
        k=(r["coordinate"],r["filename"])
        if k not in missing or r["status"]!="BYTE_MATCH" or r["expected_sha256"]!=r["download_sha256"] or expected_missing[k]!=r["download_sha256"]:
            raise ValueError("historical byte evidence mismatch")
        prior[k]=r["download_sha256"]
        missing.remove(k)
    if missing or len(prior)!=394:
        raise ValueError("incomplete historical corroboration")
    current=json.loads(args.audit.read_text())["verification_entries"]
    entries={(r["coordinate"],r["filename"]):r["sha256"] for r in current}
    common=set(entries)&set(prior)
    if len(current)!=401 or len(entries)!=401 or len(common)!=334 or any(entries[k]!=prior[k] for k in common):
        raise ValueError("unexpected or changed retained identities")
    opener=urllib.request.build_opener(RedirectGuard())
    blocked=set()
    counts=Counter()
    with args.report.open("w",newline="",encoding="utf-8") as f:
        writer=csv.writer(f,delimiter="\t")
        writer.writerow(("coordinate","filename","expected_sha256","status","requested_url","effective_url","download_sha256","bytes"))
        for (coord,name),value in sorted(entries.items()):
            if (coord,name) in common:
                outcome=("HISTORICAL_MATCH","","",value,0)
            else:
                g,n,v=coord.split(":")
                parts=[*g.split("."),n,v,name]
                if any(not x or x in {".",".."} or "/" in x or "\\" in x for x in parts):
                    raise ValueError("unsafe path")
                path="/".join(quote(x,safe="") for x in parts)
                outcome=fetch(opener,repositories(g,n),path,value,blocked)
            writer.writerow((coord,name,value,*outcome))
            f.flush()
            counts[outcome[0]]+=1
            if (coord,name) not in common:
                print("NEW_PROVENANCE|"+coord+"|"+name+"|"+outcome[0],flush=True)
    print("REMEDIATED_PROVENANCE="+repr(dict(counts)))
    print(f"REMEDIATED_REPOSITORY_CORROBORATED={counts['HISTORICAL_MATCH']+counts['BYTE_MATCH']}/401")
    print("PUBLISHER_SIGNATURES=NOT_EVALUATED")
    return 0 if counts=={"HISTORICAL_MATCH":334,"BYTE_MATCH":67} else 1
if __name__=="__main__":
    raise SystemExit(main())
