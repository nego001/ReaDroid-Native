#!/usr/bin/env python3
"""Reconcile exact activation evidence into a scoped SBOM, not a trust approval."""
import argparse
import json
import csv
import zipfile
from collections import defaultdict, Counter
from pathlib import Path
from urllib.parse import quote
import recovery_gradle_evidence_audit as audit
import recovery_gradle_osv_audit as osv
from recovery_gradle_signature_reconcile import open_archive, require

ARCHIVES=[
 (16197104118,"aa8b5b7c60b802baefa0a82d324b2eeedcc9ed3a2c2ede2b32d2eae8b8611ce2"),
 (16166554681,"de776f08af59eaaac1a88fb144787364fe0fb7e65762e248ba609c80e8a7fa15"),
 (16238912612,"ddf09fa1b4cb53b16c677189fa95c450b3694a9661181ef52d24b07543f433b7"),
 (16239711917,"8b744939d7ac60d7eceb9e460ec886e6799549b7138e580336ecb879c7608bd0"),
]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    locks,prior,binary,trust=[open_archive(args.archives,*a) for a in ARCHIVES]
    raw=locks.read("online.tsv")
    require(raw==locks.read("generated.tsv")==locks.read("offline.tsv"),"graph mismatch")
    records=[tuple(s.split("|")) for s in raw.decode().splitlines() if s]
    summary,artifacts=audit.parse_inventory(records)
    require(summary==(89,770,739,173,166),"unexpected graph")
    scope=defaultdict(set)
    for r in records:
        if r[0]=="RECOVERY_COMPONENT":
            scope[r[4]].add("|".join(r[1:4]))
    delta=json.loads(locks.read("delta.json"))
    entries={(r["coordinate"],r["filename"]):r["sha256"] for r in delta["verification_entries"]}
    require(len(entries)==len(delta["verification_entries"])==399,"unexpected metadata count")
    require(all(entries.get(k)==h for k,(_,h) in artifacts.items()),"artifact hash missing")
    prov=list(csv.DictReader(prior.read("provenance.tsv").decode().splitlines(),delimiter="\t"))
    old={(r["coordinate"],r["filename"]):r for r in prov}
    require(len(old)==len(prov)==401,"old provenance incomplete")
    common=entries.keys()&old.keys()
    added=entries.keys()-old.keys()
    require(len(common)==395 and len(added)==4,"unexpected delta")
    require(all(old[k]["expected_sha256"]==old[k]["download_sha256"]==entries[k] and old[k]["status"] in ("HISTORICAL_MATCH","BYTE_MATCH") for k in common),"retained provenance mismatch")
    new=json.loads(binary.read("activation-binary.json"))["repository_evidence"]
    new_by={(r["coordinate"],r["filename"]):r for r in new}
    require(all(new_by[k]["status"]=="BYTE_MATCH" and new_by[k]["sha256"]==entries[k] for k in added),"new provenance mismatch")
    ledger=json.loads(trust.read("trust-ledger.json"))
    by={(r["coordinate"],r["filename"]):r for r in ledger}
    require(len(by)==len(ledger)==399 and {k:r["artifact_sha256"] for k,r in by.items()}==entries,"trust coverage mismatch")
    require(all(r["accepted"] is False and r["publisher_authenticated"] is False for r in ledger),"unexpected trust")
    gates=Counter(r["gate"] for r in ledger)
    require(gates=={"PUBLISHER_IDENTITY_PENDING":174,"BLOCK_EXPIRED_KEY":139,"BLOCK_UNAPPROVED_HASH":55,"BLOCK_MISSING_SIGNATURE":31},"unexpected gates")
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
         "metadata":{"component":{"type":"application","name":"NegrecoDroid activation Gradle laboratory"},
         "properties":[{"name":"negrecodroid:scope","value":"Observed Gradle modules including buildscript and tests; not complete APK runtime inventory"},
                       {"name":"negrecodroid:dependency-edges","value":"not captured"},
                       {"name":"negrecodroid:publisher-authentication","value":"not established"},
                       {"name":"negrecodroid:repository-corroboration","value":"395 retained plus 4 new metadata identities"},
                       {"name":"negrecodroid:trust-gate","value":"blocked"}]},
         "components":components}
    require(len({c["bom-ref"] for c in components})==173,"duplicate component")
    (args.output/"activation-gradle.cdx.json").write_text(json.dumps(bom,indent=2)+"\n")
    result=osv.scan(queries)
    require(len(result)==len(queries),"incomplete OSV")
    findings=[{"coordinate":c,"advisory_ids":sorted(ids)} for c,ids in zip(sorted(scope),result)]
    (args.output/"fresh-osv.json").write_text(json.dumps({"source":osv.URL,"components":findings},indent=2)+"\n")
    print("ACTIVATION_SBOM_COMPONENTS=173")
    print("ACTIVATION_SBOM_ARTIFACT_COVERAGE=166/166")
    print("ACTIVATION_SBOM_REPOSITORY_EVIDENCE=399/399")
    print("ACTIVATION_SBOM_TRUST_COVERAGE=399/399")
    print("ACTIVATION_FRESH_OSV_COVERAGE=173/173")
    print("ACTIVATION_FRESH_OSV_FLAGGED="+str(sum(bool(x) for x in result)))
    print("FINAL_TRUST_GATE=BLOCKED")
    return 1 if any(result) else 0
if __name__=="__main__":
    raise SystemExit(main())
