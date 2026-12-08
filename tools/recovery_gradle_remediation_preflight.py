#!/usr/bin/env python3
"""Preflight candidate Maven versions, not a dependency override or compatibility approval."""
import argparse
import hashlib
import json
import time
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import quote
import recovery_gradle_evidence_audit as audit
import recovery_gradle_osv_audit as osv
from recovery_gradle_upstream_sidecars import RedirectGuard, CENTRAL

GROUP_TARGETS = {
    "io.netty": "4.1.137.Final",
    "org.bouncycastle": "1.85",
}
MODULE_TARGETS = {
    "com.google.guava:guava": "33.7.2-jre",
    "com.google.protobuf:protobuf-java": "3.25.5",
    "com.google.protobuf:protobuf-java-util": "3.25.5",
    "commons-io:commons-io": "2.14.0",
    "org.apache.commons:commons-compress": "1.26.0",
    "org.bitbucket.b_c:jose4j": "0.9.6",
    "org.jdom:jdom2": "2.0.6.1",
}

def pom_identity(payload):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(payload)
    if root.tag == "{http://maven.apache.org/POM/4.0.0}project":
        prefix = "{http://maven.apache.org/POM/4.0.0}"
    elif root.tag == "project":
        prefix = ""
    else:
        raise ValueError("unexpected POM root or namespace")
    def field(parent, name):
        nodes = parent.findall(prefix+name)
        if len(nodes)>1:
            raise ValueError("ambiguous POM field: "+name)
        if not nodes:
            return None
        if len(nodes[0]) or not nodes[0].text or not nodes[0].text.strip():
            raise ValueError("invalid POM field: "+name)
        return nodes[0].text.strip()
    parents = root.findall(prefix+"parent")
    if len(parents)>1:
        raise ValueError("ambiguous POM parent")
    parent = parents[0] if parents else None
    group = field(root,"groupId") or (field(parent,"groupId") if parent is not None else None)
    name = field(root,"artifactId")
    version = field(root,"version") or (field(parent,"version") if parent is not None else None)
    if any(not x or "$" in x for x in (group,name,version)):
        raise ValueError("unresolved POM identity")
    return (group,name,version), ("MAVEN_NAMESPACE" if prefix else "NO_NAMESPACE")

def check_pom(opener, group, name, version):
    path = "/".join(quote(x,safe="") for x in [*group.split("."),name,version,name+"-"+version+".pom"])
    url = CENTRAL+path
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"NegrecoDroid-Remediation-Preflight/1.0","Accept-Encoding":"identity"})
            with opener.open(req,timeout=20) as response:
                if response.status != 200:
                    return {"status":"UNEXPECTED_HTTP","url":url}
                payload = response.read(2*1024*1024+1)
                if len(payload)>2*1024*1024 or not payload:
                    return {"status":"INVALID_SIZE","url":url}
                try:
                    identity, namespace = pom_identity(payload)
                except (ValueError, ET.ParseError) as exc:
                    return {"status":"POM_IDENTITY_UNCONFIRMED","url":url,"error":str(exc),"sha256":hashlib.sha256(payload).hexdigest()}
                if identity!=(group,name,version):
                    return {"status":"POM_IDENTITY_UNCONFIRMED","url":url,"declared":list(identity),"namespace":namespace}
                return {"status":"POM_FOUND","url":url,"effective_url":response.geturl(),"bytes":len(payload),"sha256":hashlib.sha256(payload).hexdigest(),"namespace":namespace}
        except urllib.error.HTTPError as e:
            if e.code not in (429,500,502,503,504) or attempt==2:
                return {"status":f"HTTP_{e.code}","url":url}
        except (urllib.error.URLError,TimeoutError,OSError):
            if attempt==2:
                return {"status":"FETCH_ERROR","url":url}
        except ET.ParseError:
            return {"status":"INVALID_POM","url":url}
        time.sleep(5*(attempt+1))
    raise RuntimeError("unreachable")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("triage",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    triage=json.loads(args.triage.read_text())
    flagged={c["coordinate"] for c in triage["components"]}
    if len(flagged)!=14 or len(triage["advisories"])!=59:
        raise ValueError("historical triage mismatch")
    graph,_=audit.baseline()
    observed={r[4] for r in graph if r[0]=="RECOVERY_COMPONENT"}
    plan=[]
    for coordinate in sorted(observed):
        g,n,v=coordinate.split(":")
        target=MODULE_TARGETS.get(g+":"+n,GROUP_TARGETS.get(g))
        if target:
            plan.append({"old":coordinate,"candidate":g+":"+n+":"+target,"flagged":coordinate in flagged})
    if len(plan)!=21 or {r["old"] for r in plan if r["flagged"]}!=flagged:
        raise ValueError("candidate plan coverage mismatch")
    opener=urllib.request.build_opener(RedirectGuard())
    for row in plan:
        g,n,v=row["candidate"].split(":")
        time.sleep(.35)
        row["repository"]=check_pom(opener,g,n,v)
        print("CANDIDATE_POM|"+row["candidate"]+"|"+row["repository"]["status"],flush=True)
    queries=[]
    for row in plan:
        g,n,v=row["candidate"].split(":")
        queries.append({"package":{"ecosystem":"Maven","name":g+":"+n},"version":v})
    found=osv.scan(queries)
    for row,ids in zip(plan,found):
        row["candidate_advisory_ids"]=sorted(ids)
        print("CANDIDATE_OSV|"+row["candidate"]+"|"+str(len(ids)),flush=True)
    passed=sum(r["repository"]["status"]=="POM_FOUND" and not r["candidate_advisory_ids"] for r in plan)
    report={"scope":"Candidate version preflight only; POM availability and OSV lookup do not establish artifact authenticity, compatibility or safe resolution.",
            "baseline_flagged":14,"candidate_modules":len(plan),"passed":passed,"plan":plan}
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    print("CANDIDATE_POM_RESULTS="+repr(dict(Counter(r["repository"]["status"] for r in plan))))
    print(f"CANDIDATE_PREFLIGHT={passed}/{len(plan)}")
    print("COMPATIBILITY=NOT_EVALUATED")
    return 0 if passed==len(plan) else 1

if __name__=="__main__":
    raise SystemExit(main())
