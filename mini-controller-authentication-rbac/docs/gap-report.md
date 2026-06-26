# Gap Report — mini-controller-authentication-rbac

## Missing Items by Priority

### High Priority (None)
All L1-L6 topics covered.

### Medium Priority
| # | Topic | Level | Gap | Plan |
|---|-------|-------|-----|------|
| 1 | Argon2id KDF | L5 | Only PBKDF2 implemented | Add Argon2id reference impl |
| 2 | ABAC attribute resolution | L8 | Context is hardcoded, not from PIP | Add policy info point connector |
| 3 | Certificate-based auth | L7 | X.509 validation not implemented | Add IEC 62351-4 cert check |

### Low Priority
| # | Topic | Level | Gap | Plan |
|---|-------|-------|-----|------|
| 4 | Biometric template storage | L8 | Documented only | Future biometric module |
| 5 | Hardware security module | L7 | No HSM integration | Future HSM PKCS#11 module |
| 6 | Post-quantum signatures | L9 | Documented only | SPHINCS+/Dilithium integration |
| 7 | Blockchain audit trail | L9 | Documented only | Merkle tree audit chain |
| 8 | AI behavioral auth | L9 | Documented only | Anomaly detection model |

## Remediation Plan
- M1-M3: Add to roadmap for v1.1
- M4-M8: Research topics, require new submodule
