#!/usr/bin/env bash
# Retry only a confirmed Maven Central HTTP 429 during Gradle classpath resolution.
set -euo pipefail
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3; do
    : > "$log"
    if "$@" 2>&1 | tee "$log"; then
        exit 0
    else
        status=${PIPESTATUS[0]}
        # A logging failure must not become a success.
        if [ "$status" -eq 0 ]; then exit 1; fi
    fi
    if [ "$attempt" -eq 3 ] || ! grep -Fq "Could not resolve all artifacts for configuration ':classpath'" "$log" || ! grep -Eq 'Could not GET .https://repo\.maven\.apache\.org/maven2/.*Received status code 429' "$log"; then
        exit "$status"
    fi
    delay=$((attempt * 30))
    printf 'GRADLE_CLASSPATH_429_RETRY attempt=%s delay=%ss\n' "$attempt" "$delay"
    sleep "$delay"
done
