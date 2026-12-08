#!/usr/bin/env python3
"""Resolve OSV advisory details and classify affected observed Gradle configurations."""
import argparse
import json
import urllib.request
import urllib.error
import time
from pathlib import Path
from urllib.parse import quote
from collections import defaultdict
import recovery_gradle_evidence_audit as audit

def fetch(ident):
    url = "https://api.osv.dev/v1/vulns/" + quote(ident, safe="")
    for i in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                if response.geturl() != url or response.status != 200:
                    raise ValueError("unexpected advisory endpoint")
                raw = response.read(2*1024*1024+1)
                if len(raw)>2*1024*1024:
                    raise ValueError("advisory exceeds bound")
                entry = json.loads(raw)
                if entry.get("id") != ident:
                    raise ValueError("advisory identity mismatch")
                return entry
        except urllib.error.HTTPError as e:
            if e.code not in (429,500,502,503,504) or i==2:
                raise
        except (urllib.error.URLError,TimeoutError):
            if i==2:
                raise
        time.sleep(5*(i+1))
    raise RuntimeError("retry exhausted")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("osv",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    graph,_=audit.baseline()
    scopes=defaultdict(set)
    for r in graph:
        if r[0]=="RECOVERY_COMPONENT":
            scopes[r[4]].add("|".join(r[1:4]))
    report=json.loads(args.osv.read_text())
    components=report["components"]
    if len(components)!=172 or {c["coordinate"] for c in components}!=set(scopes):
        raise ValueError("report scope mismatch")
    ids=sorted({i for c in components for i in c["advisory_ids"]})
    if len(ids)!=59 or sum(bool(c["advisory_ids"]) for c in components)!=14:
        raise ValueError("unexpected historical report counts")
    details={}
    for ident in ids:
        time.sleep(.15)
        details[ident]=fetch(ident)
        print("ADVISORY_DETAIL|"+ident,flush=True)
    # Alias groups are candidate equivalence only, not a count of exploitable flaws.
    parents={i:i for i in ids}
    def root(i):
        while parents[i]!=i:
            i=parents[i]
        return i
    owners={}
    for i,d in details.items():
        for key in [i]+d.get("aliases",[]):
            if key in owners:
                parents[root(i)]=root(owners[key])
            owners[key]=i
    triage=[]
    for c in components:
        if not c["advisory_ids"]:
            continue
        coordinate=c["coordinate"]
        g,n,v=coordinate.split(":")
        entries=[]
        for ident in c["advisory_ids"]:
            d=details[ident]
            affected=[a for a in d.get("affected",[]) if a.get("package",{}).get("ecosystem")=="Maven" and a["package"].get("name")==g+":"+n]
            if not affected:
                raise ValueError("advisory package mismatch: "+ident)
            fixes=sorted({e["fixed"] for a in affected for r in a.get("ranges",[]) for e in r.get("events",[]) if "fixed" in e})
            entries.append({"id":ident,"aliases":d.get("aliases",[]),"severity":d.get("severity",[]),"withdrawn":d.get("withdrawn"),"reported_fixed_events":fixes,"affected":affected})
        observed=sorted(scopes[coordinate])
        category="BUILD_AND_INTERNAL_TEST" if any("|project|" in x for x in observed) else "BUILD_ONLY"
        if any("|project|" in x and "|_internal-unified-test-platform-" not in x for x in observed):
            category="OTHER_PROJECT_SCOPE_REVIEW"
        triage.append({"coordinate":coordinate,"scope":category,"configurations":observed,"advisories":entries})
    args.output.write_text(json.dumps({"source":"https://api.osv.dev/v1/vulns/","snapshot_query_time":report["queried_at_utc"],"advisories":details,"components":triage,"alias_candidate_groups":len({root(i) for i in ids}),"limitations":"Reported fixed events require version-range and compatibility review. No reachability or production packaging claim."},indent=2)+"\n")
    print("OSV_ADVISORY_DETAILS=59/59")
    print("OSV_ALIAS_CANDIDATE_GROUPS="+str(len({root(i) for i in ids})))
    print("OSV_TRIAGE_COMPONENTS=14/14")
    print("REMEDIATION_NOT_YET_QUALIFIED")
if __name__=="__main__":
    main()
