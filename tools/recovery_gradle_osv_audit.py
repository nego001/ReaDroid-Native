#!/usr/bin/env python3
"""Query OSV for every exact observed Maven component; fail on incomplete coverage."""
import argparse
import datetime
import json
import time
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import quote
import recovery_gradle_evidence_audit as audit

URL = "https://api.osv.dev/v1/querybatch"

def request(queries):
    data = json.dumps({"queries":queries}).encode()
    for attempt in range(3):
        try:
            req = urllib.request.Request(URL,data=data,headers={"Content-Type":"application/json","Accept":"application/json"})
            with urllib.request.urlopen(req,timeout=45) as response:
                if response.geturl() != URL or response.status != 200:
                    raise ValueError("unexpected OSV endpoint")
                body = response.read(8*1024*1024+1)
                if len(body) > 8*1024*1024:
                    raise ValueError("OSV response too large")
                return json.loads(body)
        except urllib.error.HTTPError as exc:
            if exc.code not in (429,500,502,503,504) or attempt == 2:
                raise
        except (urllib.error.URLError,TimeoutError):
            if attempt == 2:
                raise
        time.sleep(5*(attempt+1))
    raise RuntimeError("OSV retry exhausted")

def scan(queries, client=request):
    found = [set() for _ in queries]
    pending = [(i,q,None) for i,q in enumerate(queries)]
    tokens = [set() for _ in queries]
    for round_no in range(50):
        if not pending:
            return found
        next_pending = []
        for start in range(0,len(pending),50):
            batch = pending[start:start+50]
            payload = [dict(q, page_token=t) if t else q for _,q,t in batch]
            response = client(payload)
            rows = response.get("results")
            if not isinstance(rows,list) or len(rows) != len(batch):
                raise ValueError("OSV batch response count mismatch")
            for (i,q,_),row in zip(batch,rows):
                if not isinstance(row,dict) or set(row)-{"vulns","next_page_token"}:
                    raise ValueError("unexpected OSV result")
                vulns = row.get("vulns",[])
                if not isinstance(vulns,list):
                    raise ValueError("invalid vulnerability list")
                for item in vulns:
                    ident = item.get("id") if isinstance(item,dict) else None
                    if not isinstance(ident,str) or not ident:
                        raise ValueError("invalid advisory identity")
                    found[i].add(ident)
                token = row.get("next_page_token")
                if token:
                    if not isinstance(token,str) or token in tokens[i]:
                        raise ValueError("invalid or repeated page token")
                    tokens[i].add(token)
                    next_pending.append((i,q,token))
        pending = next_pending
    raise ValueError("OSV pagination limit exceeded")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sbom",type=Path)
    p.add_argument("report",type=Path)
    args = p.parse_args()
    bom = json.loads(args.sbom.read_text())
    graph,_ = audit.baseline()
    expected = {r[4] for r in graph if r[0]=="RECOVERY_COMPONENT"}
    if bom.get("bomFormat")!="CycloneDX" or bom.get("specVersion")!="1.5":
        raise ValueError("unexpected SBOM format")
    components = bom["components"]
    coords = [":".join(c[k] for k in ("group","name","version")) for c in components]
    if len(coords)!=172 or set(coords)!=expected:
        raise ValueError("SBOM does not match baseline")
    queries = []
    for c in components:
        purl = "pkg:maven/"+quote(c["group"],safe="")+"/"+quote(c["name"],safe="")+"@"+quote(c["version"],safe="")
        if c["purl"]!=purl or c["bom-ref"]!=purl:
            raise ValueError("inconsistent package identity")
        queries.append({"package":{"ecosystem":"Maven","name":c["group"]+":"+c["name"]},"version":c["version"]})
    found = scan(queries)
    report = {"source":URL,"queried_at_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "scope":"172 observed Gradle modules, includes buildscript and test configurations; no reachability claim",
              "components":[{"coordinate":coord,"purl":c["purl"],"advisory_ids":sorted(ids)} for coord,c,ids in zip(coords,components,found)]}
    args.report.write_text(json.dumps(report,indent=2)+"\n")
    print("OSV_QUERY_COVERAGE=172/172")
    print("OSV_COMPONENTS_WITH_MATCHES="+str(sum(bool(x) for x in found)))
    print("OSV_UNIQUE_ADVISORIES="+str(len(set().union(*found))))
    print("OSV_FINDINGS_REQUIRE_TRIAGE")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
