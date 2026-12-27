#!/usr/bin/env python3
"""Print a YAML document as canonical JSON (sorted keys): the golden tests compare meaning, not
formatting. Anchors, aliases and merge keys are resolved by the parser."""
import json, sys
import yaml
with open(sys.argv[1], encoding="utf-8") as f:
    doc = yaml.safe_load(f)
json.dump(doc, sys.stdout, sort_keys=True, ensure_ascii=False, indent=1)
sys.stdout.write("\n")
