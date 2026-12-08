#!/usr/bin/env python3
"""Build and audit a scoped SBOM from the qualified remediated graph and provenance."""
import argparse
import csv
import json
from collections import defaultdict, Counter
from pathlib import Path
from urllib.parse import quote
import recovery_gradle_evidence_audit as audit
import recovery_gradle_osv_audit as osv

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("graph",type=Path)
    p.add_argument("lock_audit",type=Path)
    p.add_argument("provenance",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    records=audit.read_rows(args.inventory,"|")
    summary,artifacts=audit.parse_inventory(records)
    if summary!=(89,771,740,174,167):
        raise ValueError("unexpected remediated graph")
    graph=json.loads(args.graph.read_text())
    if len(graph["target_checks"])!=22 or not all(all(r[k] for k in ("old_absent","new_present","retained_scopes")) for r in graph["target_checks"]):
        raise ValueError("incomplete remediation")
    scope=defaultdict(set)
    for r in records:
        if r[0]=="RECOVERY_COMPONENT":
            scope[r[4]].add("|".join(r[1:4]))
    historical_osv=graph["osv"]
    if len(historical_osv)!=174 or {r["coordinate"] for r in historical_osv}!=set(scope) or any(r["advisory_ids"] for r in historical_osv):
        raise ValueError("historical OSV scope or findings mismatch")
    lock=json.loads(args.lock_audit.read_text())
    entries={(r["coordinate"],r["filename"]):r["sha256"] for r in lock["verification_entries"]}
    if len(entries)!=401 or len(lock["verification_entries"])!=401 or any(entries.get(k)!=h for k,(_,h) in artifacts.items()):
        raise ValueError("lock metadata coverage mismatch")
    with args.provenance.open(newline="",encoding="utf-8") as f:
        prov=list(csv.DictReader(f,delimiter="\t"))
    if len(prov)!=401 or {(r["coordinate"],r["filename"]):r["download_sha256"] for r in prov}!=entries or any(r["expected_sha256"]!=r["download_sha256"] for r in prov):
        raise ValueError("provenance mismatch")
    if Counter(r["status"] for r in prov)!={"HISTORICAL_MATCH":334,"BYTE_MATCH":67}:
        raise ValueError("incomplete provenance")
    components=[]
    queries=[]
    for coord,configs in sorted(scope.items()):
        g,n,v=coord.split(":")
        purl="pkg:maven/"+quote(g,safe="")+"/"+quote(n,safe="")+"@"+quote(v,safe="")
        properties=[{"name":"negrecodroid:gradle:configuration","value":c} for c in sorted(configs)]
        for (c,file),(size,h) in sorted(artifacts.items()):
            if c==coord:
                properties.append({"name":"negrecodroid:observed:artifact","value":file+"|"+size+"|"+h})
        components.append({"type":"library","bom-ref":purl,"group":g,"name":n,"version":v,"purl":purl,"properties":properties})
        queries.append({"package":{"ecosystem":"Maven","name":g+":"+n},"version":v})
    args.output.mkdir(parents=True,exist_ok=True)
    bom={"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
         "metadata":{"component":{"type":"application","name":"NegrecoDroid remediated Gradle laboratory"},
                     "properties":[{"name":"negrecodroid:scope","value":"Observed Gradle module identities including buildscript and test configurations; not a complete application runtime SBOM"},
                                   {"name":"negrecodroid:dependency-edges","value":"not captured"},
                                   {"name":"negrecodroid:publisher-authentication","value":"not established"},
                                   {"name":"negrecodroid:repository-corroboration","value":"401 metadata identities"},
                                   {"name":"negrecodroid:baseline","value":"494dd815f7ed092d6b1ec9d8297fa4d49e9bde81"}]},
         "components":components}
    (args.output/"remediated-gradle.cdx.json").write_text(json.dumps(bom,indent=2)+"\n")
    print("REMEDIATED_SBOM_COMPONENTS=174")
    print("REMEDIATED_SBOM_ARTIFACT_COVERAGE=167/167")
    print("REMEDIATED_SBOM_REPOSITORY_EVIDENCE=401/401")
    result=osv.scan(queries)
    findings=[{"coordinate":c,"advisory_ids":sorted(ids)} for c,ids in zip(sorted(scope),result)]
    (args.output/"fresh-osv.json").write_text(json.dumps({"source":osv.URL,"components":findings},indent=2)+"\n")
    print("REMEDIATED_FRESH_OSV_COVERAGE=174/174")
    print("REMEDIATED_FRESH_OSV_FLAGGED="+str(sum(bool(x) for x in result)))
    return 1 if any(result) else 0
if __name__=="__main__":
    raise SystemExit(main())
