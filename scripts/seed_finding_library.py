"""Create a new finding-library YAML skeleton:  python scripts/seed_finding_library.py xss 'Cross-Site Scripting' CWE-79"""

import sys
from pathlib import Path

if len(sys.argv) < 4:
    sys.exit("usage: seed_finding_library.py <slug> <title> <CWE-n> [CWE-m ...]")
slug, title, *cwes = sys.argv[1:]
path = Path(__file__).resolve().parents[1] / "data" / "finding_library" / f"{slug}.yaml"
if path.exists():
    sys.exit(f"{path} exists")
path.write_text(
    f'''id: LIB-{slug.upper()}-001
title: {title}
cwe: {cwes}
match_titles: ["{title.lower()}"]
default_cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"   # set a sensible default
description: >-
  TODO
business_impact: >-
  TODO
remediation: >-
  TODO (get this reviewed by a senior consultant before use)
references: []
''',
    encoding="utf-8",
)
print("created", path)
