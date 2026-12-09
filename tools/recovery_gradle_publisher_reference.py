#!/usr/bin/env python3
"""Map qualified signature evidence to explicitly scoped official publisher references.

A project-published key/fingerprint is identity corroboration, not release approval.
Current revocation, historical authorization, and final trust policy remain separate.
"""
import argparse
import json
import re
import tempfile
import urllib.request
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from recovery_gradle_signature_reconcile import open_archive, require, digest, NoRedirect
from recovery_gradle_key_normalization import gpg, identities
from recovery_gradle_trust_diagnosis import RESULTS

TRUST=(16239711917,"8b744939d7ac60d7eceb9e460ec886e6799549b7138e580336ecb879c7608bd0")
KOTLIN="2FBA29D08D2E25EE84C132C30729A0AFF8999A87"
COMMONS="2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB"
BC="7B121B76A7ED6CE6E60AD51784E913A8E3A748C0"
SOURCES=[
 ("kotlin","https://kotlinlang.org/docs/security.html",KOTLIN,"html"),
 ("commons","https://downloads.apache.org/commons/KEYS",COMMONS,"key"),
 ("bouncycastle","https://downloads.bouncycastle.org/java/bc_maven_public_key.asc",BC,"key"),
]

class VisibleText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts=[]
        self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style"):
            self.skip+=1
    def handle_endtag(self,tag):
        if tag in ("script","style") and self.skip:
            self.skip-=1
    def handle_data(self,data):
        if not self.skip:
            self.parts.append(data)

def scope(label,coordinate):
    g,n,v=coordinate.split(":")
    if label=="kotlin":
        return g=="org.jetbrains.kotlin" and (n=="kotlin-reflect" or n.startswith("kotlin-stdlib"))
    if label=="commons":
        return (g=="commons-codec" and n=="commons-codec") or (g=="commons-io" and n=="commons-io") or (g=="org.apache.commons" and n in ("commons-compress","commons-lang3","commons-parent"))
    if label=="bouncycastle":
        return g=="org.bouncycastle" and n in ("bcpkix-jdk18on","bcprov-jdk18on","bcutil-jdk18on") and v=="1.85"
    return False

def get(opener,url,limit):
    req=urllib.request.Request(url,headers={"User-Agent":"NegrecoDroid-Publisher-Evidence/1.0","Accept-Encoding":"identity"})
    with opener.open(req,timeout=30) as response:
        raw=response.read(limit+1)
        require(response.status==200 and response.geturl()==url and 0<len(raw)<=limit,"invalid official response")
        return raw

def reference(opener,out,label,url,fp,kind):
    row={"project":label,"url":url,"expected_primary_fingerprint":fp,"status":"REFERENCE_UNRESOLVED"}
    try:
        raw=get(opener,url,16*1024*1024)
        (out/(label+(".html" if kind=="html" else ".asc"))).write_bytes(raw)
        row.update(sha256=digest(raw),bytes=len(raw))
        if kind=="html":
            parser=VisibleText()
            parser.feed(raw.decode("utf-8"))
            visible=" ".join(" ".join(parser.parts).split())
            match=re.search(r"Fingerprint:\s*"+r"\s*".join(fp[i:i+4] for i in range(0,len(fp),4)),visible,re.I)
            if match and "Maven Central" in visible:
                row["status"]="OFFICIAL_FINGERPRINT_MATCH"
        else:
            with tempfile.TemporaryDirectory() as home:
                result=gpg(home,"--with-colons","--import-options","show-only","--dry-run","--import",data=raw)
                primary,fps=identities(result.stdout)
                row["published_primary_fingerprints"]=primary
                row["published_packet_fingerprints"]=fps
                if result.returncode==0 and fp in primary:
                    row["status"]="OFFICIAL_PRIMARY_KEY_MATCH"
    except (OSError,ValueError) as exc:
        row["error"]=type(exc).__name__
    return row

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    trust=open_archive(args.archives,*TRUST)
    ledger=json.loads(trust.read("trust-ledger.json"))
    current={(r["coordinate"],r["filename"]):r for r in ledger}
    require(len(current)==len(ledger)==399,"ledger scope mismatch")
    old={}
    for item in RESULTS:
        z=open_archive(args.archives,*item)
        for line in z.read("verification.jsonl").splitlines():
            r=json.loads(line)
            k=(r["coordinate"],r["filename"])
            require(k not in old,"duplicate signature record")
            old[k]=r
    require(len(old)==401,"previous scope mismatch")
    new={(r["coordinate"],r["filename"]):r for r in json.loads(trust.read("new-signatures.json"))}
    groups=defaultdict(list)
    for k,r in sorted(current.items()):
        require(r["accepted"] is False and r["publisher_authenticated"] is False,"unexpected trust")
        if r["gate"]!="PUBLISHER_IDENTITY_PENDING":
            continue
        evidence=new.get(k) or old[k]
        require(evidence["artifact_sha256"]==r["artifact_sha256"] and evidence.get("status",evidence.get("signature_status"))=="CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED","signature evidence mismatch")
        signer=evidence["signer_fingerprint"]
        primary=evidence["primary_fingerprint"]
        require(all(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}",f) for f in (signer,primary)),"invalid fingerprint")
        groups[primary].append({"coordinate":k[0],"filename":k[1],"sha256":r["artifact_sha256"],"signer_fingerprint":signer,"primary_fingerprint":primary})
    require(len(groups)==33 and sum(map(len,groups.values()))==174,"publisher scope mismatch")
    opener=urllib.request.build_opener(NoRedirect())
    refs=[reference(opener,args.output,*s) for s in SOURCES]
    report=[]
    for primary,rows in sorted(groups.items()):
        for r in rows:
            matching=[x for x in refs if x["expected_primary_fingerprint"]==primary and scope(x["project"],r["coordinate"])]
            r.update(reference_status=matching[0]["status"] if matching else "NOT_REVIEWED",reference_url=matching[0]["url"] if matching else None,publisher_authenticated=False,accepted=False)
            report.append(r)
    require(len(report)==174,"coverage mismatch")
    (args.output/"publisher-reference.json").write_text(json.dumps(refs,indent=2)+"\n")
    (args.output/"publisher-scope.json").write_text(json.dumps(report,indent=2)+"\n")
    print("PUBLISHER_SCOPE=174/174")
    print("PRIMARY_KEYS=33")
    print("REFERENCE_RESULTS="+repr(dict(Counter(r["reference_status"] for r in report))))
    for r in refs:
        print("OFFICIAL_REFERENCE|"+r["project"]+"|"+r["status"])
    print("PUBLISHER_ACCEPTED=0")
    print("FINAL_TRUST_GATE=BLOCKED")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
