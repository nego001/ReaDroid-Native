#!/usr/bin/env python3
"""Bounded activation replacement experiment: compare graph and fresh metadata."""
import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from recovery_gradle_evidence_audit import parse_inventory, read_rows, require
from recovery_gradle_osv_audit import scan
from recovery_gradle_signature_reconcile import open_archive

OLD="com.sun.activation:javax.activation:1.2.0"
NEW="com.sun.activation:jakarta.activation:1.2.2"
REVOKED="net.java:jvnet-parent:1"
LEGACY="com.android.tools.build:transform-api:2.0.0-deprecated-use-gradle-api"
NS={"v":"https://schema.gradle.org/dependency-verification"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("control","report","previous"):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    old=read_rows(args.control,"|")
    new=read_rows(args.report/"online.tsv","|")
    before,oa=parse_inventory(old)
    after,na=parse_inventory(new)
    require(before==(89,770,739,173,166),"unexpected control graph")
    require(new==read_rows(args.report/"generated.tsv","|")==read_rows(args.report/"offline.tsv","|"),"graph changed")
    occ=lambda rs:{r for r in rs if r[0] in ("RECOVERY_COMPONENT","RECOVERY_ARTIFACT")}
    removed=occ(old)-occ(new)
    added=occ(new)-occ(old)
    report={"before":before,"after":after,"removed":sorted(removed),"added":sorted(added)}
    out=args.report/"delta.json"
    out.write_text(json.dumps(report,indent=2)+"\n")
    require({r for r in old if r[0]=="RECOVERY_GRAPH_BEGIN"}=={r for r in new if r[0]=="RECOVERY_GRAPH_BEGIN"},"configuration set changed")
    require(removed=={r for r in occ(old) if r[4]==OLD} and len(removed)==2,"unexpected removals")
    require(len(added)==2 and all(r[4]==NEW and r[1:4]==(":","buildscript","classpath") for r in added),"unexpected additions")
    require(after==before,"unexpected counts")
    require({k:v for k,v in na.items() if k[0]!=NEW}=={k:v for k,v in oa.items() if k[0]!=OLD},"other bytes changed")
    require((args.report/"before").read_bytes()==(args.report/"after").read_bytes(),"snapshot changed")
    xml=ET.parse(args.report/"candidate/gradle/verification-metadata.xml").getroot()
    config=xml.find("v:configuration",NS)
    require(config is not None and config.findtext("v:verify-metadata",namespaces=NS)=="true" and config.findtext("v:verify-signatures",namespaces=NS)=="false","unexpected metadata policy")
    require([x.tag.rsplit("}",1)[-1] for x in config]==["verify-metadata","verify-signatures"],"unexpected exceptions")
    entries={}
    for c in xml.findall("v:components/v:component",NS):
        coordinate=":".join(c.attrib[k] for k in ("group","name","version"))
        for a in c.findall("v:artifact",NS):
            key=(coordinate,a.attrib["name"])
            hashes=a.findall("v:sha256",NS)
            require(key not in entries and len(a)==len(hashes)==1 and len(hashes[0])==0,"invalid checksum policy")
            value=hashes[0].attrib["value"]
            require(len(value)==64 and all(x in "0123456789abcdef" for x in value),"invalid digest")
            entries[key]=value
    oldaudit=json.loads(open_archive(args.previous,16168456375,"f28ebb853e702bf9e6c4c238f697124c98c7d9427a03c366126bddc38c037a53").read("audit.json"))
    previous={(r["coordinate"],r["filename"]):r["sha256"] for r in oldaudit["verification_entries"]}
    common=entries.keys() & previous.keys()
    report.update(metadata_count=len(entries),metadata_removed=sorted(previous.keys()-entries.keys()),metadata_added=sorted(entries.keys()-previous.keys()),
                  retained_metadata=len(common),changed_metadata=sorted(k for k in common if entries[k]!=previous[k]),
                  verification_entries=[{"coordinate":k[0],"filename":k[1],"sha256":v} for k,v in sorted(entries.items())],
                  publisher_authentication="NOT_ESTABLISHED")
    out.write_text(json.dumps(report,indent=2)+"\n")
    require(not report["changed_metadata"],"retained metadata changed")
    require(not any(k[0] in (OLD,REVOKED,LEGACY,"com.sun.activation:all:1.2.0") for k in entries),"blocked legacy metadata remains")
    require(all(entries.get(k)==v[1] for k,v in na.items()),"artifact verification coverage incomplete")
    coords=sorted({r[4] for r in new if r[0]=="RECOVERY_COMPONENT"})
    findings=scan([{"package":{"ecosystem":"Maven","name":":".join(c.split(":")[:2])},"version":c.split(":")[2]} for c in coords])
    require(len(findings)==len(coords),"incomplete OSV response")
    report["osv"]=[{"coordinate":c,"advisory_ids":sorted(ids)} for c,ids in zip(coords,findings)]
    out.write_text(json.dumps(report,indent=2)+"\n")
    print("ACTIVATION_EXACT_DELTA_PASS")
    print("REVOKED_PARENT_ABSENT_FROM_GENERATED_METADATA")
    print("ACTIVATION_METADATA_COUNT="+str(len(entries)))
    print("ACTIVATION_OSV_FLAGGED="+str(sum(bool(x) for x in findings)))
    require(not any(findings),"OSV findings")
    print("ACTIVATION_AUDIT_PASS")
if __name__=="__main__":
    main()
