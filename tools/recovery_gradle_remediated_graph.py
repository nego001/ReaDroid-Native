#!/usr/bin/env python3
"""Compare actual remediated Gradle inventory to approved baseline and rescan all selected versions."""
import argparse
import json
from pathlib import Path
from collections import defaultdict
import recovery_gradle_evidence_audit as audit
import recovery_gradle_osv_audit as osv

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan",type=Path)
    p.add_argument("inventory",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    plan=json.loads(args.plan.read_text())
    if plan["passed"]!=21 or len(plan["plan"])!=21:
        raise ValueError("unqualified plan")
    targets={r["old"]:r["candidate"] for r in plan["plan"]}
    base,_=audit.baseline()
    records=audit.read_rows(args.inventory,"|")
    summary,artifacts=audit.parse_inventory(records)
    old_graphs={r[1:] for r in base if r[0]=="RECOVERY_GRAPH_BEGIN"}
    new_graphs={r[1:] for r in records if r[0]=="RECOVERY_GRAPH_BEGIN"}
    if old_graphs!=new_graphs:
        raise ValueError("configuration coverage changed")
    old_scopes=defaultdict(set)
    new_scopes=defaultdict(set)
    for rows, scopes in [(base,old_scopes),(records,new_scopes)]:
        for r in rows:
            if r[0]=="RECOVERY_COMPONENT":
                scopes[r[4]].add("|".join(r[1:4]))
    selected=set(new_scopes)
    target_checks=[]
    for old,new in sorted(targets.items()):
        target_checks.append({"old":old,"new":new,"old_absent":old not in selected,
                              "new_present":new in selected,
                              "retained_scopes":old_scopes[old]<=new_scopes[new]})
    queries=[]
    coordinates=sorted(selected)
    for c in coordinates:
        g,n,v=c.split(":")
        queries.append({"package":{"ecosystem":"Maven","name":g+":"+n},"version":v})
    findings=osv.scan(queries)
    report={"configuration_count":summary[0],"components":len(selected),"artifact_identities":len(artifacts),
            "target_checks":target_checks,"added":sorted(selected-set(old_scopes)),
            "removed":sorted(set(old_scopes)-selected),
            "osv":[{"coordinate":c,"advisory_ids":sorted(ids)} for c,ids in zip(coordinates,findings)],
            "scope":"Observed resolution only; no build compatibility, signatures or execution reachability claim."}
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    passed=sum(all(r[k] for k in ("old_absent","new_present","retained_scopes")) for r in target_checks)
    print(f"REMEDIATION_TARGETS={passed}/21")
    print(f"REMEDIATION_CONFIGURATIONS={summary[0]}")
    print(f"REMEDIATION_OSV_COVERAGE={len(coordinates)}/{len(coordinates)}")
    print(f"REMEDIATION_OSV_FLAGGED={sum(bool(x) for x in findings)}")
    print("REMEDIATION_COMPATIBILITY=NOT_EVALUATED")
    return 0 if passed==21 and not any(findings) else 1

if __name__=="__main__":
    raise SystemExit(main())
