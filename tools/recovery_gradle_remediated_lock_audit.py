#!/usr/bin/env python3
"""Verify remediated lock candidate bytes and observed SHA256 coverage independently."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path
import xml.etree.ElementTree as ET
import recovery_gradle_evidence_audit as audit

NS={"v":"https://schema.gradle.org/dependency-verification"}
LOCKS={"app/buildscript-gradle.lockfile","app/gradle.lockfile","buildscript-gradle.lockfile",
       "f130fixture/buildscript-gradle.lockfile","f130fixture/gradle.lockfile"}

def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("expected",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    base,old_artifacts=audit.baseline()
    expected=audit.read_rows(args.expected,"|")
    summary,artifacts=audit.parse_inventory(expected)
    require(summary==(89,771,740,174,167),"unexpected remediated inventory scope")
    for name in ("online.tsv","generated.tsv","offline.tsv"):
        require(audit.read_rows(args.evidence/name,"|")==expected,name+" differs from qualified graph")
    require((args.evidence/"result.txt").read_text().strip()=="RECOVERY_LOCK_LAB_STRICT_OFFLINE_PASS","missing strict marker")
    before=(args.evidence/"before").read_text().splitlines()
    after=(args.evidence/"after").read_text().splitlines()
    require(before==after,"candidate changed")
    root=args.evidence/"candidate"
    wanted=LOCKS|{"gradle/verification-metadata.xml"}
    require({x.relative_to(root).as_posix() for x in root.rglob("*") if x.is_file()}==wanted,"unexpected candidate paths")
    seen=set()
    for line in before:
        m=re.fullmatch(r"([0-9a-f]{64})  (.+)",line)
        require(m is not None,"malformed snapshot")
        value,raw=m.groups()
        path=Path(raw)
        require(not path.is_absolute() and ".." not in path.parts,"unsafe path")
        name=path.as_posix()
        require(name in wanted and name not in seen,"unexpected snapshot entry")
        require(audit.digest(root/path)==value,"candidate hash mismatch")
        seen.add(name)
    require(seen==wanted,"snapshot incomplete")
    xml=ET.parse(root/"gradle/verification-metadata.xml").getroot()
    require(xml.tag=="{"+NS["v"]+"}verification-metadata","unexpected XML")
    config=xml.find("v:configuration",NS)
    require(config is not None and config.findtext("v:verify-metadata",namespaces=NS)=="true","metadata verification disabled")
    require([x.tag.rsplit("}",1)[-1] for x in config]==["verify-metadata","verify-signatures"],"unexpected verification policy")
    entries={}
    for c in xml.findall("v:components/v:component",NS):
        coord=":".join(c.attrib[k] for k in ("group","name","version"))
        for a in c.findall("v:artifact",NS):
            key=(coord,a.attrib["name"])
            hashes=a.findall("v:sha256",NS)
            require(key not in entries and len(hashes)==1 and len(a)==1 and len(hashes[0])==0,"ambiguous checksum policy")
            value=hashes[0].attrib.get("value","")
            require(re.fullmatch("[0-9a-f]{64}",value),"invalid SHA256")
            entries[key]=value
    missing=[k for k,(_,h) in artifacts.items() if entries.get(k)!=h]
    require(not missing,"missing or inconsistent observed artifact checksum")
    common=set(old_artifacts)&set(artifacts)
    changed=[k for k in common if old_artifacts[k]!=artifacts[k]]
    require(not changed,"unchanged artifact identities contain changed bytes")
    counts=Counter(Path(k[1]).suffix for k in entries)
    report={"scope":"Remediated observed Gradle inventory; not publisher authentication or full lock semantic coverage",
            "inventory_records":len(expected),"configurations":summary[0],"components":summary[3],
            "observed_artifacts":len(artifacts),"verified_observed_artifacts":len(artifacts)-len(missing),
            "candidate_files":len(seen),"metadata_entries":len(entries),"metadata_extensions":dict(counts),
            "unchanged_observed_artifact_identities":len(common),
            "new_observed_artifact_identities":len(set(artifacts)-common),
            "removed_observed_artifact_identities":len(set(old_artifacts)-common),
            "publisher_authentication":"NOT_EVALUATED",
            "verification_entries":[{"coordinate":c,"filename":n,"sha256":h} for (c,n),h in sorted(entries.items())]}
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    print("REMEDIATED_LOCK_SNAPSHOTS=6/6")
    print("REMEDIATED_OBSERVED_SHA256=167/167")
    print("REMEDIATED_METADATA_ENTRIES="+str(len(entries)))
    print("REMEDIATED_COMMON_ARTIFACT_BYTES="+str(len(common))+"/"+str(len(common)))
    print("REMEDIATED_INDEPENDENT_AUDIT_PASS")
if __name__=="__main__":
    main()
