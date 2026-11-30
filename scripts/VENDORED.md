# Vendored files

`scripts/claims_lint.py` and `ib_claims.json` (repository root) are byte-for-byte copies of
`sdk/python/viridis_mcp_client/claims_lint.py` and `sdk/python/viridis_mcp_client/ib_claims.json` in
[viridis-security/mcp-services-sdk](https://github.com/viridis-security/mcp-services-sdk). The SDK copy is
the source of record for theorem statuses. To sync, copy both files from the SDK and update the pinned
hashes in `python/tests/test_claims_registry.py`; the test fails on any unreviewed drift.

Run locally: `python scripts/claims_lint.py --registry ib_claims.json .`
