#!/usr/bin/env python3
"""Inspect activation JAR ABI, duplicate classes, and new metadata provenance."""
import argparse
import json
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from recovery_gradle_signature_reconcile import require, open_archive
from recovery_gradle_signature_verify import fetch_exact
from recovery_gradle_upstream_sidecars import RedirectGuard

NEW=(16197104118,"aa8b5b7c60b802baefa0a82d324b2eeedcc9ed3a2c2ede2b32d2eae8b8611ce2")
OLD=(16168456375,"f28ebb853e702bf9e6c4c238f697124c98c7d9427a03c366126bddc38c037a53")
COORDS=["com.sun.activation:javax.activation:1.2.0","com.sun.activation:jakarta.activation:1.2.2","jakarta.activation:jakarta.activation-api:1.2.1"]

def classes(path):
    with zipfile.ZipFile(path) as z:
        require(len(z.namelist())==len(set(z.namelist())) and z.testzip() is None,"invalid JAR")
        return {n[:-6].replace("/",".") for n in z.namelist() if n.endswith(".class") and not n.startswith("META-INF/") and not n.endswith("module-info.class")}

def inspect(path,name):
    p=subprocess.run(["javap","-protected","-s","-classpath",str(path),name],capture_output=True,text=True,timeout=15)
    require(p.returncode==0,"javap failed: "+name)
    lines=[s.strip() for s in p.stdout.splitlines()]
    declaration=next((s for s in lines if s.endswith("{")),None)
    require(declaration is not None,"missing class declaration")
    members=[]
    for i,s in enumerate(lines):
        if s.startswith("descriptor:"):
            require(i>0,"descriptor without declaration")
            members.append((lines[i-1],s))
    return {"declaration":declaration,"members":sorted(members)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    old=json.loads(open_archive(args.archives,*OLD).read("audit.json"))["verification_entries"]
    new=json.loads(open_archive(args.archives,*NEW).read("delta.json"))
    previous={(r["coordinate"],r["filename"]):r for r in old}
    current={(r["coordinate"],r["filename"]):r for r in new["verification_entries"]}
    require(len(previous)==401 and len(current)==399,"unexpected inventory")
    added=current.keys()-previous.keys()
    require(len(added)==4,"unexpected additions")
    selected=[next(r for r in (previous if i==0 else current).values() if r["coordinate"]==c and r["filename"].endswith(".jar")) for i,c in enumerate(COORDS)]
    evidence=[]
    opener=urllib.request.build_opener(RedirectGuard())
    blocked=set()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        paths={}
        for i,r in enumerate(selected+[current[k] for k in sorted(added) if not k[1].endswith(".jar")]):
            path=root/str(i)/r["filename"]
            path.parent.mkdir()
            status,url,size=fetch_exact(opener,r["coordinate"],r["filename"],r["sha256"],path,blocked)
            evidence.append(dict(r,status=status,source=url,bytes=size))
            require(status=="BYTE_MATCH","repository byte verification failed")
            paths[r["coordinate"]]=path if r["filename"].endswith(".jar") else paths.get(r["coordinate"],path)
        a,b,c=[paths[k] for k in COORDS]
        ca,cb,cc=map(classes,(a,b,c))
        def overlap(left,right,lc,rc):
            rows=[]
            for name in sorted(lc&rc):
                l=inspect(left,name)
                r=inspect(right,name)
                missing=sorted(set(map(tuple,l["members"]))-set(map(tuple,r["members"])))
                rows.append({"class":name,"declaration_equal":l["declaration"]==r["declaration"],"missing_protected_or_public_members":missing,"left":l,"right":r})
            return rows
        replacement=overlap(a,b,ca,cb)
        api_overlap=overlap(c,b,cc,cb)
        report={"repository_evidence":evidence,"old_classes":len(ca),"replacement_classes":len(cb),"api_classes":len(cc),
                "removed_classes":sorted(ca-cb),"added_classes":sorted(cb-ca),
                "old_api_duplicate_classes":sorted(ca&cc),"new_api_duplicate_classes":sorted(cb&cc),
                "replacement_abi":replacement,"api_overlap_abi":api_overlap,
                "scope":"Static javap public/protected declaration comparison, not full JVM linkage or behavior proof",
                "publisher_authentication":"NOT_ESTABLISHED"}
        (args.report/"activation-binary.json").write_text(json.dumps(report,indent=2)+"\n")
        print("NEW_METADATA_REPOSITORY_MATCH=4/4")
        print("ACTIVATION_CLASSES="+repr([len(ca),len(cb),len(cc)]))
        print("ACTIVATION_REMOVED_CLASSES="+repr(report["removed_classes"]))
        print("ACTIVATION_DUPLICATES_BEFORE_AFTER="+repr([len(ca&cc),len(cb&cc)]))
        print("ACTIVATION_CHANGED_DECLARATIONS="+str(sum(not r["declaration_equal"] for r in replacement)))
        print("ACTIVATION_MISSING_MEMBERS="+str(sum(len(r["missing_protected_or_public_members"]) for r in replacement)))
        print("ACTIVATION_ABI_REPORT_COMPLETE")
        # Findings are intentionally reported, not silently waived.
        return 0
if __name__=="__main__":
    raise SystemExit(main())
