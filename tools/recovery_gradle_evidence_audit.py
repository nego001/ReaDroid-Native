#!/usr/bin/env python3
"""R02.2S: independent comparison of observed Gradle evidence, not upstream authentication."""
import argparse
import hashlib
import re
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

BASE = Path(__file__).resolve().parents[1] / "docs/roadmap/recovery"
SHA = re.compile(r"[0-9a-f]{64}")
EXPECTED = (89, 783, 752, 172, 165)
EXPECTED_LOCKS = {"app/buildscript-gradle.lockfile", "app/gradle.lockfile",
                  "buildscript-gradle.lockfile", "f130fixture/buildscript-gradle.lockfile",
                  "f130fixture/gradle.lockfile"}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def read_rows(path, separator):
    return [tuple(line.split(separator)) for line in path.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")]

def parse_inventory(rows):
    graphs, modules, artifacts = set(), set(), {}
    active = None
    current_modules, current_artifacts = set(), set()
    mc = ac = 0
    summary = None
    for row in rows:
        require(summary is None, "record after summary")
        tag = row[0]
        if tag == "RECOVERY_GRAPH_BEGIN":
            require(len(row) == 4 and active is None and row[1:] not in graphs, "invalid graph begin")
            active = row[1:]
            current_modules, current_artifacts = set(), set()
        elif tag == "RECOVERY_COMPONENT":
            require(len(row) == 5 and active is not None and row[1:4] == active, "invalid component")
            coord = row[4]
            require(len(coord.split(":")) == 3 and all(coord.split(":")) and coord not in current_modules, "invalid or duplicate coordinate")
            current_modules.add(coord)
            modules.add(coord)
            mc += 1
        elif tag == "RECOVERY_ARTIFACT":
            require(len(row) == 8 and active is not None and row[1:4] == active, "invalid artifact")
            coord, name, size, digest = row[4:]
            require(coord in current_modules and name and "/" not in name and "\\" not in name
                    and size.isdecimal() and SHA.fullmatch(digest), "invalid artifact identity")
            key = (coord, name)
            require(key not in current_artifacts, "duplicate artifact occurrence")
            require(key not in artifacts or artifacts[key] == (size, digest), "conflicting artifact bytes")
            current_artifacts.add(key)
            artifacts[key] = (size, digest)
            ac += 1
        elif tag == "RECOVERY_GRAPH_END":
            require(len(row) == 6 and active is not None and row[1:4] == active, "invalid graph end")
            require(row[4:] == (f"modules={len(current_modules)}", f"artifacts={len(current_artifacts)}"), "graph counts disagree")
            graphs.add(active)
            active = None
        elif tag == "RECOVERY_INVENTORY_SUMMARY":
            require(active is None and row[1:] == (f"graphs={len(graphs)}", f"componentOccurrences={mc}", f"artifactOccurrences={ac}", "failures=0"), "summary disagrees")
            summary = (len(graphs), mc, ac, len(modules), len(artifacts))
        else:
            raise ValueError(f"unexpected record {tag}")
    require(summary is not None and active is None, "incomplete inventory")
    return summary, artifacts

def baseline():
    graph = read_rows(BASE / "R02.2Q-gradle-observed-graphs.tsv", "\t")
    summary, artifacts = parse_inventory(graph)
    require(summary == EXPECTED, f"baseline counts differ: {summary}")
    rows = read_rows(BASE / "R02.2Q-gradle-observed-artifacts.tsv", "\t")
    require(rows[0] == ("coordinate", "filename", "bytes", "sha256"), "bad catalog header")
    catalog = {}
    for row in rows[1:]:
        require(len(row) == 4 and row[:2] not in catalog, "invalid catalog row")
        catalog[row[:2]] = row[2:]
    require(catalog == artifacts, "baseline artifact catalog disagrees")
    return graph, artifacts

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def candidate(directory, graph, artifacts):
    require((directory / "result.txt").read_text().strip() == "RECOVERY_LOCK_LAB_STRICT_OFFLINE_PASS", "no strict lab pass marker")
    for name in ("online.tsv", "generated.tsv", "offline.tsv"):
        rows = read_rows(directory / name, "|")
        summary, _ = parse_inventory(rows)
        require(summary == EXPECTED and rows == graph, f"{name}: differs from approved observed baseline")
    root = (directory / "candidate").resolve()
    before = (directory / "before").read_text().splitlines()
    after = (directory / "after").read_text().splitlines()
    require(before and before == after, "lock/metadata snapshot changed")
    lock_lines = (directory / "locks").read_text().splitlines()
    require(lock_lines and len(lock_lines) == len(set(lock_lines)), "invalid lock list")
    expected_paths = {Path(x).as_posix() for x in lock_lines}
    require(expected_paths == EXPECTED_LOCKS and len(lock_lines) == len(EXPECTED_LOCKS), "unexpected or missing lock paths")
    expected_paths.add("gradle/verification-metadata.xml")
    seen = set()
    for line in before:
        match = re.fullmatch(r"([a-f0-9]{64})  (.+)", line)
        require(match is not None, "invalid snapshot row")
        value, raw = match.groups()
        rel = Path(raw)
        require(not rel.is_absolute() and ".." not in rel.parts, "unsafe snapshot path")
        name = rel.as_posix()
        require(name in expected_paths and name not in seen, "unexpected snapshot path")
        file = root / rel
        require(file.resolve().is_relative_to(root) and file.is_file() and file.stat().st_size > 0, "missing candidate file")
        require(digest(file) == value, f"candidate hash differs: {name}")
        seen.add(name)
    require(seen == expected_paths, "snapshot coverage incomplete")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    require(actual == seen, "unexpected candidate files")
    xml = ET.parse(root / "gradle/verification-metadata.xml").getroot()
    ns = {"v": "https://schema.gradle.org/dependency-verification"}
    require(xml.tag == "{https://schema.gradle.org/dependency-verification}verification-metadata", "unexpected metadata XML")
    config = xml.find("v:configuration", ns)
    require(config is not None and config.findtext("v:verify-metadata", namespaces=ns) == "true", "metadata verification disabled")
    require([x.tag.rsplit("}", 1)[-1] for x in config] == ["verify-metadata", "verify-signatures"], "unexpected verification policy or trust exception")
    entries = {}
    for component in xml.findall("v:components/v:component", ns):
        coord = ":".join(component.attrib[k] for k in ("group", "name", "version"))
        for artifact in component.findall("v:artifact", ns):
            key = (coord, artifact.attrib["name"])
            require(key not in entries, "duplicate verification entry")
            checksums = artifact.findall("v:sha256", ns)
            require(len(checksums) == 1 and len(artifact) == 1 and len(checksums[0]) == 0 and SHA.fullmatch(checksums[0].attrib.get("value", "")), "unexpected or invalid checksum policy")
            entries[key] = {checksums[0].attrib["value"]}
    require(len(entries) == 394, "unexpected verification entry count")
    missing = sorted(key for key, (_, h) in artifacts.items() if h not in entries.get(key, set()))
    print(f"OBSERVED_METADATA_COVERAGE={len(artifacts)-len(missing)}/{len(artifacts)}")
    for key in missing:
        print("MISSING_OBSERVED_HASH=" + "|".join(key))
    require(not missing, "observed artifacts not fully covered by candidate metadata")
    print(f"CANDIDATE_SNAPSHOT_FILES={len(seen)}")
    print("R02_2S_OBSERVED_COMPARISON_PASS")
    print("UPSTREAM_AUTHENTICITY=NOT_ESTABLISHED")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, help="extracted laboratory artifact directory")
    args = parser.parse_args()
    try:
        graph, artifacts = baseline()
        print("BASELINE_RECORDS=1714 GRAPHS=89 MODULE_OCCURRENCES=783 ARTIFACT_OCCURRENCES=752")
        print("BASELINE_CATALOG_MATCH=165/165")
        if args.evidence:
            candidate(args.evidence, graph, artifacts)
        else:
            print("CANDIDATE=NOT_EVALUATED")
        return 0
    except (ValueError, OSError, KeyError, ET.ParseError) as exc:
        print(f"AUDIT_FAIL: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
