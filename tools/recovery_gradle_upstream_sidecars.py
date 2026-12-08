#!/usr/bin/env python3
"""Corroborate SHA-256 using official repository sidecars; not publisher signature authentication."""
import argparse
import csv
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import quote

NS = {"v": "https://schema.gradle.org/dependency-verification"}
CENTRAL = "https://repo.maven.apache.org/maven2/"
GOOGLE = "https://dl.google.com/dl/android/maven2/"
PORTAL = "https://plugins.gradle.org/m2/"
SHA = re.compile(r"^[0-9a-fA-F]{64}(?:[ \t]+[*]?[^\r\n]+)?$")
ALLOWED = {"repo.maven.apache.org", "dl.google.com", "maven.google.com", "plugins.gradle.org", "plugins-artifacts.gradle.org"}
from urllib.parse import urlsplit

class RedirectGuard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or target.hostname not in ALLOWED or target.username or target.password:
            raise urllib.error.URLError("unapproved redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def repositories(group, name):
    if name.endswith(".gradle.plugin"):
        return (GOOGLE, PORTAL, CENTRAL)
    if group.startswith(("androidx.", "com.android.", "com.google.testing.platform", "com.google.android")) or group == "com.android":
        return (GOOGLE, CENTRAL)
    return (CENTRAL, GOOGLE)

def check(opener, bases, path, expected, blocked):
    for base in bases:
        if base in blocked:
            return "DEFERRED_RATE_LIMIT", base + path + ".sha256", "", ""
        url = base + path + ".sha256"
        time.sleep(0.35)
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": "NegrecoDroid-Provenance-Audit/1.0"}), timeout=15) as response:
                effective = response.geturl()
                value = response.read(4097).decode("ascii").strip()
            if len(value) > 4096 or not SHA.fullmatch(value):
                return "INVALID_SIDECAR", url, effective, ""
            actual = value[:64].lower()
            return ("MATCH" if actual == expected else "MISMATCH"), url, effective, actual
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            if exc.code == 429:
                blocked.add(base)
                return "RATE_LIMIT", url, "", ""
            return f"HTTP_{exc.code}", url, "", ""
        except (urllib.error.URLError, TimeoutError, UnicodeError):
            return "FETCH_ERROR", url, "", ""
    return "SIDECAR_NOT_FOUND", bases[0] + path + ".sha256", "", ""

def main():
    p = argparse.ArgumentParser()
    p.add_argument("metadata", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--limit", type=int, default=394)
    p.add_argument("--offset", type=int, default=0)
    args = p.parse_args()
    root = ET.parse(args.metadata).getroot()
    entries = []
    for component in root.findall("v:components/v:component", NS):
        group, name, version = (component.attrib[k] for k in ("group", "name", "version"))
        for artifact in component.findall("v:artifact", NS):
            filename = artifact.attrib["name"]
            digest = artifact.find("v:sha256", NS).attrib["value"]
            entries.append((group, name, version, filename, digest))
    if len(entries) != 394 or len(set(x[:4] for x in entries)) != 394:
        raise SystemExit("unexpected metadata scope")
    opener = urllib.request.build_opener(RedirectGuard())
    counts = Counter()
    blocked = set()
    with args.report.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(("coordinate", "filename", "expected_sha256", "status", "requested_url", "effective_url", "official_sha256"))
        for group, name, version, filename, digest in entries[args.offset:args.offset + args.limit]:
            path = "/".join(quote(s, safe="") for s in [*group.split("."), name, version, filename])
            result = check(opener, repositories(group, name), path, digest, blocked)
            writer.writerow((":".join((group, name, version)), filename, digest, *result))
            f.flush()
            counts[result[0]] += 1
            print(f"PROVENANCE|{group}:{name}:{version}|{filename}|{result[0]}", flush=True)
    print("SIDECAR_RESULTS=" + repr(dict(sorted(counts.items()))))
    print("PUBLISHER_SIGNATURES=NOT_EVALUATED")
    # Missing sidecars are unresolved, never interpreted as matches.
    return 1 if counts["MISMATCH"] or counts["INVALID_SIDECAR"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
