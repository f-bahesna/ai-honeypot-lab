#!/usr/bin/env bash
# Downloads the CISA Known Exploited Vulnerabilities catalog to lab-data/kev.json.
# This is a plain download of a public file from cisa.gov; it contacts nothing else.
# The probe then uses it instead of the KEV flags stored in data/cve-feed.json.
set -euo pipefail
cd "$(dirname "$0")/.."
URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
mkdir -p lab-data && chmod 700 lab-data
TMP_FILE="lab-data/.kev-download.json"
curl -fsS --max-time 60 --proto '=https' -o "$TMP_FILE" "$URL"
# Refuse anything that is not the catalog (for example an HTML error page).
if ! jq -e '.catalogVersion and (.vulnerabilities | length > 0)' "$TMP_FILE" >/dev/null; then
  echo "download is not the KEV catalog; kept the old lab-data/kev.json (if any)" >&2
  exit 1
fi
chmod 600 "$TMP_FILE"
mv "$TMP_FILE" lab-data/kev.json
jq -r '"saved lab-data/kev.json: catalog \(.catalogVersion), \(.vulnerabilities | length) CVEs"' lab-data/kev.json
