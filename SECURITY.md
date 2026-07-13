# Security

Do not disclose device records, pairing bundles, PSKs, signaling messages, SDP, ICE candidates or packet captures in a
public issue. The project owner must supply the private responsible-disclosure contact before a release is published;
until that contact exists, security reports must remain private and release publication is blocked. Do not use a public
issue as a fallback.

A private report should contain the affected commit/version, deployment mode, impact, and a secret-free reproducer.
Replace device IDs and addresses with synthetic values and remove query strings, credentials, proofs, nonces, session
tags, SDP, ICE candidates, and packet contents. Coordinate disclosure and key rotation with the owner before publishing.

If a production credential may be exposed, first revoke the device, reload the daemon, confirm its session is absent,
remove its conntrack state, and rotate/re-pair through a trusted local channel. Never attach a plaintext backup.
