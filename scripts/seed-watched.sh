#!/usr/bin/env bash
# Puts known-good files into the watched directory and records them as the baseline.
set -euo pipefail
D="${LAB_DATA_DIR:-lab-data}"
mkdir -p "$D/watched" && chmod 700 "$D"
echo "port: 8080" > "$D/watched/config.yml"
echo "remember to rotate keys" > "$D/watched/notes.txt"
chmod 644 "$D/watched/config.yml" "$D/watched/notes.txt"
go run ./cmd/honeypot-agent baseline
