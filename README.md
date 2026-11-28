# json-structure-digest

Compute a deterministic SHA-256 fingerprint for a JSON document without printing values. Object key order and insignificant whitespace do not affect the digest; array order does. Duplicate object keys and non-standard constants such as NaN are rejected to avoid ambiguous results.

```powershell
py .\json_structure_digest.py C:\data\one.json
py .\json_structure_digest.py C:\data\one.json C:\data\two.json --format json
```

Canonicalization uses Python's JSON encoder with sorted keys, compact separators, ASCII escaping, and strict standard JSON values. This is a project-specific deterministic encoding, not a claim of RFC 8785/JCS compatibility. Numeric formatting follows Python's JSON encoder. File values are never included in output; errors do not echo invalid input snippets. Requires Python 3.10+.

Test with:

```powershell
py -m unittest discover -s tests -v
```

MIT License. See [LICENSE](LICENSE).
