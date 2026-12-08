#!/usr/bin/env python3
"""Run mutation tests against the actual archived Gradle lab evidence."""
import contextlib
import io
import shutil
import sys
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET
sys.path.insert(0, str(Path(__file__).resolve().parent))
import recovery_gradle_evidence_audit as audit

source = Path(sys.argv[1])
graph, artifacts = audit.baseline()
audit.candidate(source, graph, artifacts)
print("REAL_EVIDENCE_POSITIVE_PASS")
def append(p, name):
    with (p / name).open("a") as f:
        f.write("\nCORRUPTED\n")
def rewrite_snapshot(p, raw):
    name = "gradle/verification-metadata.xml"
    f = p / "candidate" / name
    f.write_text(raw)
    for n in ("before", "after"):
        lines = (p / n).read_text().splitlines()
        (p / n).write_text("\n".join(audit.digest(f) + "  " + name if line.endswith("  " + name) else line for line in lines) + "\n")
def mutate_xml(p, old, new):
    f = p / "candidate/gradle/verification-metadata.xml"
    raw = f.read_text()
    assert old in raw
    rewrite_snapshot(p, raw.replace(old, new, 1))
def remove_lock(p):
    name = "./app/gradle.lockfile"
    (p / "candidate/app/gradle.lockfile").unlink()
    for n in ("locks", "before", "after"):
        f = p / n
        f.write_text("\n".join(x for x in f.read_text().splitlines() if not x.endswith(name)) + "\n")
cases = {
    "missing_pass_marker": lambda p: (p / "result.txt").unlink(),
    "truncated_online_inventory": lambda p: (p / "online.tsv").write_text(""),
    "extra_offline_record": lambda p: append(p, "offline.tsv"),
    "snapshot_divergence": lambda p: append(p, "after"),
    "lock_bytes_changed": lambda p: append(p, "candidate/app/gradle.lockfile"),
    "metadata_bytes_changed": lambda p: append(p, "candidate/gradle/verification-metadata.xml"),
    "extra_candidate": lambda p: (p / "candidate/unexpected").write_text("unexpected"),
    "missing_lock_with_consistent_snapshot": remove_lock,
    "metadata_verification_disabled_rehashed": lambda p: mutate_xml(p, "<verify-metadata>true", "<verify-metadata>false"),
    "trust_exception_rehashed": lambda p: mutate_xml(p, "</configuration>", '<trusted-artifacts><trust group=".*" regex="true"/></trusted-artifacts></configuration>'),
    "historical_digest_changed_rehashed": lambda p: mutate_xml(p, next(iter(artifacts.values()))[1], "0" * 64),
}
for name, mutation in cases.items():
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "case"
        shutil.copytree(source, dest)
        mutation(dest)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                audit.candidate(dest, graph, artifacts)
        except (ValueError, OSError, KeyError, ET.ParseError) as e:
            print(f"NEGATIVE_PASS|{name}|{e}")
        else:
            raise SystemExit(f"NEGATIVE_FAIL|{name}")
print(f"R02_2T_MUTATION_TESTS={len(cases)}/{len(cases)}")
