#!/bin/bash
# build-store-zip.sh (2026-12-19) — the mechanical Lens store-zip build.
# Converts the hand-rolled store-zip ritual into an instrument:
#   - builds the zip in the exact layout AMO accepted for v0.9.0/v0.10.0
#     (manifest.json + src/ + icons/ + LICENSE + managed_schema.json at zip root)
#   - asserts EVERY script/css path the manifest references resolves inside
#     the zip BEFORE handing it over — a misbuild fails loudly, not at AMO
#   - refuses to include stray root-level files (the v0.10.0 flat-misbuild class)
# Usage: scripts/build-store-zip.sh [output.zip]   (default: dist/aegisgate-lens-v<ver>-store.zip)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
VER=$(python3 -c 'import json;print(json.load(open("manifest.json"))["version"])')
OUT="${1:-dist/aegisgate-lens-v${VER}-store.zip}"
mkdir -p dist
TMP=$(mktemp /tmp/lens-zip.XXXXXX)
trap 'rm -f "$TMP"' EXIT

# --- collect: exactly the files AMO accepted, nothing else -------------------
FILES=$(mktemp)
for sub in src icons; do
  [ -d "$sub" ] || { echo "FATAL: $sub/ missing from repo root" >&2; exit 2; }
  find "$sub" -type f ! -name '.gitkeep' >> "$FILES"
done
for extra in manifest.json LICENSE managed_schema.json; do
  [ -f "$extra" ] && echo "$extra" >> "$FILES"
done
sort -o "$FILES" "$FILES"
echo "packaging $(wc -l < "$FILES") files (v${VER})"

# --- build --------------------------------------------------------------------
# NB: zip on an existing file UPDATES it (stale entries survive a file removal).
# Delete first, then build, then reverse-check that no zip entry is a ghost.
: > "$TMP"
while IFS= read -r f; do echo "$f" >> "$TMP"; done < "$FILES"
rm -f "$OUT"
zip -q -X "$OUT" -@ < "$TMP"

# --- verify: every manifest ref resolves inside the zip ------------------------
python3 - "$OUT" "$FILES" <<'EOF'
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
names = set(z.namelist())
man = json.loads(z.read("manifest.json"))
refs = []
b = man.get("background", {})
refs += b.get("scripts") or []
if "service_worker" in b: refs.append(b["service_worker"])
for cs in man.get("content_scripts", []):
    refs += cs.get("js", []) + cs.get("css", [])
for w in man.get("web_accessible_resources", []):
    refs += w.get("resources", []) if isinstance(w, dict) else [w]
refs += man.get("options_ui", {}).get("js", [])
# web_accessible_resources entries are tolerated-missing (legacy duplicate-path
# pattern shipped and accepted in v0.9.0/v0.10.0); scripts/css are NOT.
hard = []
hard += [p for p in b.get("scripts", []) if p not in names]
if "service_worker" in b and b["service_worker"] not in names:
    hard.append(b["service_worker"])
for cs in man.get("content_scripts", []):
    hard += [p for p in cs.get("js", []) + cs.get("css", []) if p not in names]
hard += [p for p in man.get("options_ui", {}).get("js", []) if p not in names]
if hard:
    print("FATAL: manifest script/css refs missing from zip:", hard); sys.exit(1)
if not any(n.startswith("src/") for n in names):
    print("FATAL: no src/ in zip — flat-misbuild class"); sys.exit(1)
ghosts = [n for n in names if not n.endswith("/") and n not in set(open(sys.argv[2]).read().split())]
if ghosts:
    print("FATAL: zip contains entries not in the tree (stale archive):", ghosts[:5]); sys.exit(1)
print(f"verify OK: {len(names)} entries, manifest refs resolve, no ghosts")
EOF

# --- receipt -------------------------------------------------------------------
echo "STORE ZIP READY: $REPO/$OUT ($(du -h "$OUT" | cut -f1), $(python3 -c "import zipfile;print(len(zipfile.ZipFile('$OUT').namelist()))") entries)"
echo "Next: upload to AMO — expect only the known advisory warnings (service_worker ignored on Firefox; banner-ui-lifecycle innerHTML x2)."
