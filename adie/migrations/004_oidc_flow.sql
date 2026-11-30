CREATE TABLE oidc_flow (
    state_hash TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    organization TEXT NOT NULL,
    provider_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
