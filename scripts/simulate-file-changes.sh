#!/usr/bin/env bash
# Simulates what an intruder does to files, inside the lab's watched
# directory only. The path is fixed; this script never touches other files.
set -euo pipefail
W="${LAB_DATA_DIR:-lab-data}/watched"
[ -f "$W/notes.txt" ] || { echo "run 'make baseline' first"; exit 1; }
WAIT=${WAIT_SECONDS:-6} # a bit longer than FIM_INTERVAL (default 5s)

step() { echo "$1"; sleep "$WAIT"; }

echo "port: 4444" > "$W/config.yml"
step "1. config.yml changed        -> expect file.modified  medium"
echo '<?php system($_GET["c"]); ?>' > "$W/shell.php"
step "2. web shell dropped         -> expect file.created   high (high-risk file name)"
chmod +x "$W/notes.txt"
step "3. notes.txt made executable -> expect file.modified  high (file became executable)"
echo "port: 8080" > "$W/config.yml"
step "4. config.yml restored       -> expect file.modified  info (matches the baseline again)"
rm "$W/notes.txt"
step "5. notes.txt deleted         -> expect file.deleted   medium"
echo "port: 1" > "$W/config.yml"; echo "port: 8080" > "$W/config.yml"
step "6. config.yml changed and restored between two scans -> expect NOTHING (false negative)"
echo "Done. Run: make events"
