#!/usr/bin/env python3
"""Trace literal Maven parent references from hash-qualified POMs; no POM is executed."""
import argparse
import json
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive, require
from recovery_gradle_signature_verify import fetch_exact
from recovery_gradle_upstream_sidecars import RedirectGuard

LOCK=(16168456375,"f28ebb853e702bf9e6c4c238f697124c98c7d9427a03c366126bddc38c037a53")
TARGET="net.java:jvnet-parent:1"
NS={"m":"http://maven.apache.org/POM/4.0.0"}

def parent_of(raw):
    require(len(raw)<=4*1024*1024,"POM exceeds inspection limit")
    require(b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),"DTD prohibited")
    root=ET.fromstring(raw)
    require(root.tag in ("project","{"+NS["m"]+"}project"),"unexpected POM root")
    prefix="m:" if root.tag.startswith("{") else ""
    p=root.find(prefix+"parent",NS)
    if p is None:
        return None
    return ":".join((p.findtext(prefix+k,default="",namespaces=NS) or "").strip() for k in ("groupId","artifactId","version"))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    z=open_archive(args.archives,*LOCK)
    entries=json.loads(z.read("audit.json"))["verification_entries"]
    require(len(entries)==401 and len({(r["coordinate"],r["filename"]) for r in entries})==401,"unexpected metadata inventory")
    poms=sorted((r for r in entries if r["filename"].endswith(".pom")),key=lambda r:(r["coordinate"],r["filename"]))
    require(len(poms)==195,"unexpected POM count")
    require(sum(r["coordinate"]==TARGET for r in poms)==1,"target scope mismatch")
    opener=urllib.request.build_opener(RedirectGuard())
    blocked=set()
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"pom.xml"
        for r in poms:
            status,url,size=fetch_exact(opener,r["coordinate"],r["filename"],r["sha256"],path,blocked)
            row=dict(r,status=status,source=url,bytes=size,parent=None)
            if status=="BYTE_MATCH":
                try:
                    row["parent"]=parent_of(path.read_bytes())
                    row["status"]="PARENT_PARSED"
                except (ET.ParseError,ValueError) as exc:
                    row["status"]="POM_PARSE_BLOCKED"
                    row["error"]=str(exc)
            path.unlink(missing_ok=True)
            rows.append(row)
            print("POM_PARENT|"+r["coordinate"]+"|"+row["status"]+"|"+str(row["parent"]),flush=True)
    known={r["coordinate"] for r in rows}
    children=defaultdict(set)
    unresolved=[]
    external=[]
    for r in rows:
        parent=r["parent"]
        if r["status"]!="PARENT_PARSED" or parent is None:
            continue
        if "$" in parent or not all(parent.split(":")):
            unresolved.append({"coordinate":r["coordinate"],"parent":parent})
            continue
        children[parent].add(r["coordinate"])
        if parent not in known:
            external.append({"coordinate":r["coordinate"],"parent":parent})
    seen={TARGET}
    frontier=[TARGET]
    chains=[]
    while frontier:
        parent=frontier.pop()
        for child in sorted(children[parent]):
            chains.append({"child":child,"parent":parent})
            if child not in seen:
                seen.add(child)
                frontier.append(child)
    report={"target":TARGET,"coverage":dict(Counter(r["status"] for r in rows)),
            "direct_children":sorted(children[TARGET]),"descendant_edges":chains,
            "unresolved_parent_expressions":unresolved,"parents_outside_inventory":external,
            "rows":rows,"scope":"Literal parent declarations in pinned POMs, not complete effective Maven models",
            "publisher_authentication":"NOT_ESTABLISHED","trust_accepted":False}
    (args.report/"parent-graph.json").write_text(json.dumps(report,indent=2)+"\n")
    print("POM_PARENT_COVERAGE="+str(sum(r["status"]=="PARENT_PARSED" for r in rows))+"/195")
    print("REVOKED_PARENT_DIRECT_CHILDREN="+repr(report["direct_children"]))
    print("REVOKED_PARENT_DESCENDANT_EDGES="+repr(chains))
    print("POM_PARENT_UNRESOLVED="+str(len(unresolved)))
    print("PUBLISHER_AUTHENTICATION=NOT_ESTABLISHED")
    return 0 if all(r["status"]=="PARENT_PARSED" for r in rows) else 1
if __name__=="__main__":
    raise SystemExit(main())
