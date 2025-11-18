# Security analysis (concise)

This is a demo/simulation. Important limitations:
- Uses symmetric HMAC signing — production requires asymmetric keys.
- Physical device compromise and key theft remain significant threats.
- Availability attacks (DoS/spam) can overload EdgeChain.
- Privacy concerns: immutable proofs must avoid storing sensitive raw data.

Mitigations:
- Key protection (secure elements)
- Rate limiting and validator set management
- ArchiveChain storing compressed proofs rather than full raw data
