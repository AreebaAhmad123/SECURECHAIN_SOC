# Global Tamper-Proof Smoke Alert Blockchain Security Infrastructure

Lightweight educational simulation of a multi-chain tamper-proof alert system.

## How to run (local / VS Code)
- Requires Python 3.8+
- No external packages required.
- From repo root:
  - Run examples:
    - `python src/examples/simple_alert_demo.py`
    - `python src/examples/multi_validator_demo.py`
    - `python src/examples/complete_pipeline_demo.py`
  - Run tests:
    - `python -m unittest discover -v`

## Notes
- This project uses HMAC-based signing for simplicity (demo purpose).
- For production use: replace HMAC by asymmetric signatures (ECDSA/RSA),
  use secure key storage (HSM/secure element), and a real distributed ledger.
