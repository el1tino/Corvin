# RFC 8785 test vectors

The files in `input/` and `output/` are the reference test data of the
JSON Canonicalization Scheme, from
[cyberphone/json-canonicalization](https://github.com/cyberphone/json-canonicalization)
(Anders Rundgren), as redistributed in the `rfc8785` package on PyPI. They
are copied unchanged and are licensed under the Apache License 2.0, a copy
of which is in `LICENSE`. Each output file is the exact canonical UTF-8
bytes of its input, with no newline at the end.

`numbers.json` holds the number serialization samples of RFC 8785
Appendix B.

Corvin's own audit format vectors, made with these rules, are in
`../audit_vectors.json`. Both are checked by the Python implementation
(`app/audit/jcs.py`) and by a separate one in JavaScript
(`scripts/check_audit_vectors.mjs`).
