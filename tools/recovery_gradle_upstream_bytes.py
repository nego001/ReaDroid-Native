#!/usr/bin/env python3
"""Corroborate missing sidecars by streaming bytes from official repositories.
Never execute downloaded content. Repository consistency is not publisher authentication.
"""
import argparse
import csv
import hashlib
import re
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from recovery_gradle_upstream_sidecars import RedirectGuard, repositories

MAX_BYTES = 512 * 1024 * 1024
MAX_SECONDS = 120

def fetch(opener, bases, path, expected, blocked):
    attempts = []
    for base in bases:
        url = base + path
        if base in blocked:
            attempts.append("DEFERRED_RATE_LIMIT")
            continue
        time.sleep(.35)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "NegrecoDroid-Provenance-Audit/1.1", "Accept-Encoding": "identity"})
            with opener.open(request, timeout=20) as response:
                if response.status != 200:
                    return "UNEXPECTED_HTTP", url, response.geturl(), "", 0
                effective = response.geturl()
                h = hashlib.sha256()
                total = 0
                deadline = time.monotonic() + MAX_SECONDS
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_BYTES or time.monotonic() > deadline:
                        return "RESOURCE_LIMIT", url, effective, "", total
                    h.update(chunk)
                value = h.hexdigest()
                return ("BYTE_MATCH" if value == expected else "BYTE_MISMATCH"), url, effective, value, total
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                attempts.append("NOT_FOUND")
                continue
            if exc.code == 429:
                blocked.add(base)
                attempts.append("RATE_LIMIT")
                continue
            attempts.append(f"HTTP_{exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError):
            attempts.append("FETCH_ERROR")
    return ("NOT_FOUND" if all(x == "NOT_FOUND" for x in attempts) else "UNRESOLVED:" + ",".join(attempts)), bases[0] + path, "", "", 0

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sidecars", type=Path)
    p.add_argument("report", type=Path)
    args = p.parse_args()
    with args.sidecars.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    keys = [(r["coordinate"], r["filename"]) for r in rows]
    if len(rows) != 394 or len(set(keys)) != 394:
        raise SystemExit("unexpected source inventory")
    counts = Counter(r["status"] for r in rows)
    if counts != {"MATCH":196,"SIDECAR_NOT_FOUND":198}:
        raise SystemExit("unexpected source survey outcomes")
    opener = urllib.request.build_opener(RedirectGuard())
    blocked = set()
    results = Counter()
    with args.report.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(("coordinate","filename","expected_sha256","status","requested_url","effective_url","download_sha256","bytes"))
        for r in rows:
            if r["status"] != "SIDECAR_NOT_FOUND":
                continue
            group, name, version = r["coordinate"].split(":")
            filename = r["filename"]
            expected = r["expected_sha256"]
            if not re.fullmatch("[0-9a-f]{64}", expected) or any(not x or x in {".",".."} or "/" in x or "\\" in x for x in [*group.split("."),name,version,filename]):
                raise SystemExit("unsafe artifact coordinate")
            path = "/".join(quote(x, safe="") for x in [*group.split("."),name,version,filename])
            result = fetch(opener, repositories(group,name), path, expected, blocked)
            writer.writerow((r["coordinate"],filename,expected,*result))
            f.flush()
            results[result[0]] += 1
            print(f"BYTE_PROVENANCE|{r['coordinate']}|{filename}|{result[0]}",flush=True)
    print("BYTE_RESULTS=" + repr(dict(sorted(results.items()))))
    print(f"REPOSITORY_CORROBORATED={196+results['BYTE_MATCH']}/394")
    print("PUBLISHER_SIGNATURES=NOT_EVALUATED")
    return 0 if results == {"BYTE_MATCH":198} else 1

if __name__ == "__main__":
    raise SystemExit(main())
