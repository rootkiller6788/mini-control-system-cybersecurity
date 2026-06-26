# Mini Control System Cybersecurity

A collection of **from-scratch, zero-dependency C implementations** of industrial control system (ICS) cybersecurity concepts. Each module maps to top-tier university courses, bridging IEC 62443 standards and NIST guidelines with runnable C code.

## Sub-Modules

| Sub-Module | Topics | Key Courses |
|-----------|--------|-------------|
| [mini-controller-authentication-rbac](mini-controller-authentication-rbac/) | RBAC, MFA/TOTP, password policies, credential management, session management, audit logging | MIT 6.858, NIST SP 800-82 |
| [mini-defense-in-depth-zones-conduits](mini-defense-in-depth-zones-conduits/) | Defense-in-Depth analysis, ICS/OT security standards mapping, IEC 62443-3-2 risk assessment, NIST CSF | CMU 24-677, Purdue ECE 602 |
| [mini-iec62443-industrial-security](mini-iec62443-industrial-security/) | IEC 62443 access control (RBAC/ABAC), security audit & event logging, cryptographic primitives for IACS | CMU 24-677, MIT 6.858 |
| [mini-incident-response-disaster-recovery](mini-incident-response-disaster-recovery/) | BIA, RTO/RPO calculation, DR strategy selection, failover & restoration, ML anomaly detection for ICS | MIT 6.858, NIST SP 800-61 |
| [mini-industrial-firewall-ids-ips](mini-industrial-firewall-ids-ips/) | Stateful firewall, signature-based IDS, IPS actions, Modbus DPI, packet filter (BPF), anomaly detection | CMU 24-677, Stanford CS155 |
| [mini-network-segmentation-vlan-nat](mini-network-segmentation-vlan-nat/) | Purdue Model topology, VLAN segmentation, NAT for ICS perimeter, perimeter defense strategies | CMU 24-677, Georgia Tech ECE 6550 |
| [mini-secure-remote-access-dmz](mini-secure-remote-access-dmz/) | DMZ topology (PERA), VPN tunnel (IPsec/IKEv2), bastion host, secure authentication, firewall rules | CMU 24-677, Georgia Tech ECE 6550 |
| [mini-security-monitoring-siem-soc](mini-security-monitoring-siem-soc/) | SIEM alert management, event correlation engine, incident response playbooks, SOC operations | Stanford EE392, Georgia Tech ECE 6550 |

## Design Philosophy

- **Zero external dependencies** — pure C (C99/C11), only `libc` and `libm`
- **Self-contained modules** — each directory has its own `Makefile`, `include/`, `src/`, `examples/`, `demos/`, `tests/`
- **Standards-to-code mapping** — every module aligns with IEC 62443, NIST SP 800-82, and MITRE ATT&CK for ICS
- **Practical demos** — authentication engines, firewall rule matchers, IDS signature scanners, SIEM correlators, and more

## Building

Each module is standalone. Navigate to a module directory and run:

```bash
cd mini-controller-authentication-rbac
make all    # build everything
make test   # run tests
```

Requires **GCC** and **GNU Make**.

## Project Structure

```
mini-control-system-cybersecurity/
├── mini-controller-authentication-rbac/       # RBAC, MFA, credential management
├── mini-defense-in-depth-zones-conduits/      # Defense-in-Depth, IEC 62443-3-2 risk assessment
├── mini-iec62443-industrial-security/         # IEC 62443 access control, audit, cryptography
├── mini-incident-response-disaster-recovery/  # BIA, RTO/RPO, DR planning & execution
├── mini-industrial-firewall-ids-ips/          # Firewall engine, IDS/IPS, Modbus DPI
├── mini-network-segmentation-vlan-nat/        # Purdue Model, VLAN, NAT, perimeter defense
├── mini-secure-remote-access-dmz/             # DMZ topology, VPN, bastion host
└── mini-security-monitoring-siem-soc/         # SIEM, event correlation, SOC playbooks
```

## License

MIT
