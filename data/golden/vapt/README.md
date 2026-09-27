# Golden set (VAPT)
Put ~20 past findings here as `case_XXX.json` (gitignored: client data!). Format:

{ "name": "sqli-search",
  "raw": { ...RawFinding JSON... },
  "expect": { "cwe": ["CWE-89"], "severity_in": ["Critical","High"], "must_mention": ["parameterised"] } }

Build them from reports you already delivered and consultants approved. Anonymise first.
