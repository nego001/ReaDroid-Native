#!/usr/bin/env python3
"""Produce scoped CycloneDX 1.5 inventory from observed external Gradle module identities.
No dependency edges, SDK/native/local inputs, or runtime-only completeness are claimed.
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote
import recovery_gradle_evidence_audit as audit

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    graph, artifacts = audit.baseline()
    scopes = defaultdict(set)
    for r in graph:
        if r[0] == "RECOVERY_COMPONENT":
            scopes[r[4]].add("|".join(r[1:4]))
    assert len(scopes) == 172
    components = []
    for coord, configs in sorted(scopes.items()):
        group, name, version = coord.split(":")
        purl = "pkg:maven/" + quote(group, safe="") + "/" + quote(name, safe="") + "@" + quote(version, safe="")
        props = [{"name":"negrecodroid:gradle:configuration","value":c} for c in sorted(configs)]
        for (c, file), (size, digest) in sorted(artifacts.items()):
            if c == coord:
                props.append({"name":"negrecodroid:observed:artifact","value":file+"|"+size+"|"+digest})
        components.append({"type":"library","bom-ref":purl,"group":group,"name":name,"version":version,"purl":purl,"properties":props})
    bom = {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
           "metadata":{"component":{"type":"application","name":"NegrecoDroid recovery baseline"},
                       "properties":[{"name":"negrecodroid:scope","value":"Observed external Gradle module identities across project and buildscript configurations; not complete application runtime SBOM"},
                                     {"name":"negrecodroid:dependency-edges","value":"not captured"},
                                     {"name":"negrecodroid:publisher-authentication","value":"not established"},
                                     {"name":"negrecodroid:baseline","value":"494dd815f7ed092d6b1ec9d8297fa4d49e9bde81"}]},
           "components":components}
    args.output.write_text(json.dumps(bom,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(f"SCOPED_SBOM_COMPONENTS={len(components)}")
    print("SBOM_DEPENDENCY_EDGES=NOT_CAPTURED")
    print("SBOM_SCOPE=OBSERVED_GRADLE_MODULES_ONLY")

if __name__ == "__main__":
    main()
