#!/usr/bin/env python3
"""Reconcile the activation candidate trust ledger and inspect four new signatures."""
import argparse
import json
import re
import tempfile
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from recovery_gradle_signature_reconcile import open_archive, require, digest, NoRedirect
from recovery_gradle_signature_survey import signature, inspect_packet
from recovery_gradle_signature_verify import fetch_exact
from recovery_gradle_normalized_verify import verify
from recovery_gradle_key_normalization import normalize
from recovery_gradle_upstream_sidecars import CENTRAL, RedirectGuard

NEW=(16197104118,"aa8b5b7c60b802baefa0a82d324b2eeedcc9ed3a2c2ede2b32d2eae8b8611ce2")
OLD=(16175170271,"379d74b46126d45968cf3fee09218315e82c23680ee731004ee40874a3de5fc3")
BINARY=(16238912612,"ddf09fa1b4cb53b16c677189fa95c450b3694a9661181ef52d24b07543f433b7")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",type=Path)
    p.add_argument("report",type=Path)
    args=p.parse_args()
    args.report.mkdir(parents=True,exist_ok=True)
    new=json.loads(open_archive(args.archives,*NEW).read("delta.json"))["verification_entries"]
    old=json.loads(open_archive(args.archives,*OLD).read("trust-ledger.json"))
    binary=json.loads(open_archive(args.archives,*BINARY).read("activation-binary.json"))
    key=lambda r:(r["coordinate"],r["filename"])
    current={key(r):r for r in new}
    previous={key(r):r for r in old}
    require(len(new)==len(current)==399 and len(old)==len(previous)==401,"inventory size mismatch")
    common=current.keys() & previous.keys()
    added=current.keys()-previous.keys()
    removed=previous.keys()-current.keys()
    require((len(common),len(added),len(removed))==(395,4,6),"unexpected ledger delta")
    require(all(current[k]["sha256"]==previous[k]["artifact_sha256"] for k in common),"retained bytes changed")
    require(all(previous[k]["accepted"] is False and previous[k]["publisher_authenticated"] is False for k in previous),"prior trust unexpectedly granted")
    evidence={key(r):r for r in binary["repository_evidence"]}
    require(all(k in evidence and evidence[k]["status"]=="BYTE_MATCH" and evidence[k]["sha256"]==current[k]["sha256"] and evidence[k]["source"].startswith(CENTRAL) for k in added),"new provenance mismatch")
    ledger=[dict(previous[k],evidence_basis="RETAINED_PRIOR_EVIDENCE_NOT_REEVALUATED") for k in sorted(common)]
    results=[]
    opener=urllib.request.build_opener(RedirectGuard())
    keys=urllib.request.build_opener(NoRedirect())
    blocked=set()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        home=root/"gnupg"
        home.mkdir(mode=0o700)
        for i,k in enumerate(sorted(added)):
            r=current[k]
            coord,name=k
            g,n,v=coord.split(":")
            path="/".join(quote(x,safe="") for x in [*g.split("."),n,v,name])
            artifact=root/"artifact"
            state,source,size=fetch_exact(opener,coord,name,r["sha256"],artifact,blocked)
            require(state=="BYTE_MATCH" and source==CENTRAL+path,"same-origin artifact verification failed")
            state,url,effective,raw=signature(opener,(CENTRAL,),path,blocked)
            row={"coordinate":coord,"filename":name,"artifact_sha256":r["sha256"],"artifact_source":source,
                 "signature_source":effective or url,"publisher_identity":"NOT_ESTABLISHED","publisher_authenticated":False,"accepted":False}
            if state=="NOT_FOUND":
                gate="BLOCK_MISSING_SIGNATURE"
                result="SIGNATURE_NOT_FOUND"
            elif state!="AVAILABLE":
                gate="BLOCK_UNRESOLVED_SIGNATURE"
                result=state
            else:
                require(effective==CENTRAL+path+".asc","signature origin mismatch")
                packet,fps,ids=inspect_packet(raw,str(home))
                row.update(signature_sha256=digest(raw),claimed_fingerprints=fps,claimed_keyids=ids)
                sp=args.report/(str(i)+".asc")
                sp.write_bytes(raw)
                claim=fps[0] if len(fps)==1 else ids[0] if not fps and len(ids)==1 else ""
                result="CANDIDATE_KEY_MISSING_OR_AMBIGUOUS"
                gate="BLOCK_UNRESOLVED_SIGNATURE"
                if packet=="SIGNATURE_PACKET" and re.fullmatch(r"[0-9A-F]{16}|[0-9A-F]{40}|[0-9A-F]{64}",claim):
                    keyurl="https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x"+claim
                    try:
                        req=urllib.request.Request(keyurl,headers={"User-Agent":"NegrecoDroid-Activation-Trust/1.0","Accept-Encoding":"identity"})
                        with keys.open(req,timeout=20) as response:
                            keyraw=response.read(2*1024*1024+1)
                            require(response.status==200 and 0<len(keyraw)<=2*1024*1024,"invalid key response")
                        key_status,detail,normalized=normalize(keyraw,claim)
                        row.update(key_source=keyurl,key_status=key_status,key_detail=detail)
                        if normalized:
                            ring=args.report/(str(i)+".gpg")
                            ring.write_bytes(normalized)
                            result,detail=verify(home,ring.resolve(),sp.resolve(),artifact,{detail["signer_candidate"]},{detail["primary_candidate"]})
                            row.update(detail)
                            gate={"CRYPTOGRAPHIC_MATCH_UNAUTHENTICATED":"PUBLISHER_IDENTITY_PENDING",
                                  "VALID_SIGNATURE_WEAK_OR_UNREVIEWED_HASH":"BLOCK_UNAPPROVED_HASH",
                                  "VALID_SIGNATURE_LIFECYCLE_BLOCKED":"BLOCK_REVOKED_KEY" if "REVKEYSIG" in detail.get("status_codes",[]) else "BLOCK_LIFECYCLE"}.get(result,"BLOCK_INVALID_OR_UNQUALIFIED_SIGNATURE")
                    except (OSError,ValueError) as exc:
                        row["key_error"]=type(exc).__name__
                elif packet!="SIGNATURE_PACKET":
                    result=packet
            row.update(signature_status=result,gate=gate,evidence_basis="NEW_SAME_ORIGIN_VERIFICATION")
            results.append(row)
            ledger.append(row)
            print("ACTIVATION_NEW_SIGNATURE|"+coord+"|"+name+"|"+result,flush=True)
    require(len(ledger)==399 and {key(r) for r in ledger}==set(current),"ledger coverage mismatch")
    require(all(r["accepted"] is False for r in ledger),"trust unexpectedly granted")
    (args.report/"new-signatures.json").write_text(json.dumps(results,indent=2)+"\n")
    (args.report/"trust-ledger.json").write_text(json.dumps(sorted(ledger,key=key),indent=2)+"\n")
    print("ACTIVATION_LEDGER_RETAINED=395")
    print("ACTIVATION_LEDGER_NEW=4")
    print("ACTIVATION_LEDGER_GATES="+repr(dict(Counter(r["gate"] for r in ledger))))
    print("ACTIVATION_LEDGER_ACCEPTED=0")
    print("FINAL_TRUST_GATE=BLOCKED")
    # A report completion is not a trust approval.
    return 0

if __name__=="__main__":
    raise SystemExit(main())
