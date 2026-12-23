#!/bin/sh
# Loads tremolo's alert rules and dashboards from apps/tremolo/helmrelease.yaml
# with the tremolo version that file deploys, the way the server does. A
# dashboard that doesn't parse stops tremolo from starting, so run this before
# pushing a change to that file (CI runs it too). Needs docker and python3 with
# PyYAML; nothing leaves the machine but the image pull.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=$(python3 - "$work" <<'PY'
import os, sys, yaml
out = sys.argv[1]
docs = [d for d in yaml.safe_load_all(open("apps/tremolo/helmrelease.yaml")) if d and d.get("kind") == "HelmRelease"]
spec = docs[0]["spec"]
values = spec["values"]
for sub, items in (("rules", values.get("alerts", {}).get("rules", {})), ("dashboards", values.get("dashboards", {}))):
    os.makedirs(os.path.join(out, sub))
    for name, text in items.items():
        with open(os.path.join(out, sub, os.path.basename(name)), "w") as f:
            f.write(text)
print(spec["chart"]["spec"]["version"])
PY
)
chmod -R a+rX "$work"
docker run --rm --network none -v "$work:/c:ro" "ghcr.io/tpural/tremolo:$version" \
	check --rules-dir /c/rules --dashboards /c/dashboards
