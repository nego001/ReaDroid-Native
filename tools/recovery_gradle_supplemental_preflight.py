#!/usr/bin/env python3
"""Extend the exact 21-candidate plan by one independently qualified transitive target."""
import argparse
import json
import urllib.request
from pathlib import Path
from recovery_gradle_remediation_preflight import check_pom
from recovery_gradle_upstream_sidecars import RedirectGuard
from recovery_gradle_osv_audit import scan

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan",type=Path)
    p.add_argument("previous_graph",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    plan=json.loads(args.plan.read_text())
    graph=json.loads(args.previous_graph.read_text())
    old="org.apache.commons:commons-lang3:3.14.0"
    target="org.apache.commons:commons-lang3:3.18.0"
    if plan["passed"]!=21 or len(plan["plan"])!=21 or graph["configuration_count"]!=89:
        raise ValueError("unexpected source evidence")
    if [x for x in graph["osv"] if x["advisory_ids"]]!=[{"coordinate":old,"advisory_ids":["GHSA-j288-q9x7-2f5v"]}]:
        raise ValueError("unexpected residual findings")
    if old not in graph["added"] or any(r["old"].rsplit(":",1)[0]==old.rsplit(":",1)[0] for r in plan["plan"]):
        raise ValueError("unexpected supplemental identity")
    g,n,v=target.split(":")
    repository=check_pom(urllib.request.build_opener(RedirectGuard()),g,n,v)
    ids=sorted(scan([{"package":{"ecosystem":"Maven","name":g+":"+n},"version":v}])[0])
    print("SUPPLEMENTAL_POM="+repository["status"])
    print("SUPPLEMENTAL_OSV="+str(len(ids)))
    if repository["status"]!="POM_FOUND" or ids:
        raise ValueError("supplemental candidate did not qualify")
    plan["plan"].append({"old":old,"candidate":target,"flagged":True,"repository":repository,"candidate_advisory_ids":ids,
                         "supplemental_scopes":[":|buildscript|classpath"]})
    plan["passed"]=22
    plan["candidate_modules"]=22
    args.output.write_text(json.dumps(plan,indent=2)+"\n")
    print("EXTENDED_PREFLIGHT=22/22")
if __name__=="__main__":
    main()
