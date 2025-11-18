# Architecture (summary)

Components:
- IoT Device: signs alerts and sends to Edge node.
- Edge Node(s): validate alerts, run local EdgeChain.
- EdgeChain: local chain storing full alerts.
- AuditChain: global chain storing block hashes of EdgeChain blocks.
- ArchiveChain: stores compressed proofs (Merkle roots / summaries).
- Multi-party validation: simple majority of validators on edge.

Data flow:
Device -> Edge Node -> Multi-party validation -> EdgeChain -> Anchor to AuditChain -> ArchiveChain proof -> Dashboard

Security:
- Signing (HMAC in demo) for authenticity
- Nonce + timestamp for replay protection
- Cross-chain anchoring for tamper evidence
