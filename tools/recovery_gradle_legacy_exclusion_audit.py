#!/usr/bin/env python3
"""Require an exact inventory delta limited to the legacy transform-api module."""
import argparse
import json
from collections import defaultdict
from pathlib import Path
from recovery_gradle_evidence_audit import parse_inventory, read_rows, require
from recovery_gradle_osv_audit import scan

TARGET="com.android.tools.build:transform-api:2.0.0-deprecated-use-gradle-api"

def occurrences(rows):
    return {r for r in rows if r[0] in ("RECOVERY_COMPONENT","RECOVERY_ARTIFACT")}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("expected","control","candidate","report"):
        p.add_argument(arg,type=Path)
    args=p.parse_args()
    expected=read_rows(args.expected,"|")
    control=read_rows(args.control,"|")
    candidate=read_rows(args.candidate,"|")
    before,old_artifacts=parse_inventory(control)
    after,new_artifacts=parse_inventory(candidate)
    require(before==(89,771,740,174,167) and control==expected,"control differs from approved graph")
    require({r for r in control if r[0]=="RECOVERY_GRAPH_BEGIN"}=={r for r in candidate if r[0]=="RECOVERY_GRAPH_BEGIN"},"configuration set changed")
    old=occurrences(control)
    new=occurrences(candidate)
    target={r for r in old if r[4]==TARGET}
    require(len(target)==2 and all(r[1:4]==(":","buildscript","classpath") for r in target),"unexpected original legacy scope")
    removed=old-new
    added=new-old
    report={"before":before,"after":after,"removed":sorted(removed),"added":sorted(added),
            "expected_removed":sorted(target),"publisher_authentication":"NOT_ESTABLISHED",
            "scope":"Experimental exclusion and observed graph only"}
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    require(removed==target and not added,"unexpected exclusion delta")
    require(after==(89,770,739,173,166),"unexpected candidate counts")
    require(new_artifacts=={k:v for k,v in old_artifacts.items() if k[0]!=TARGET},"remaining artifact bytes changed")
    coords=sorted({r[4] for r in new if r[0]=="RECOVERY_COMPONENT"})
    findings=scan([{"package":{"ecosystem":"Maven","name":":".join(c.split(":")[:2])},"version":c.split(":")[2]} for c in coords])
    report["osv"]=[{"coordinate":c,"advisory_ids":sorted(ids)} for c,ids in zip(coords,findings)]
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    print("LEGACY_EXACT_DELTA_PASS")
    print("LEGACY_REMAINING_ARTIFACTS=166/166")
    print("LEGACY_OSV_COVERAGE=173/173")
    print("LEGACY_OSV_FLAGGED="+str(sum(bool(x) for x in findings)))
    require(not any(findings),"new OSV matches")
if __name__=="__main__":
    main()
