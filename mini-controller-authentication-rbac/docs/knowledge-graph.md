# Knowledge Graph — Controller Authentication & RBAC

## L1: Definitions (Complete)
- RBAC Role types (Viewer, Operator, Supervisor, Engineer, Admin, Auditor, Emergency)
- Permission bitmask set (22 permissions: read/write/force/download/user admin etc.)
- Authentication factor types (Password, Token, Biometric, Certificate, Location, Behavior)
- Authentication levels (None, Single, Two, Three, Adaptive)
- Session state machine (Inactive→Authenticating→Authenticated→Active→Expired→Terminated)
- Password policy levels (Basic, Standard, Strong, High)
- KDF algorithms (PBKDF2-SHA256, Argon2id, bcrypt)
- Audit event types (32 event types per IEC 62443)
- IEC 62443 Foundational Requirements (FR1-FR7)
- Audit severity levels (Syslog RFC 5424 alignment)

## L2: Core Concepts (Complete)
- RBAC0: Flat role-permission assignment
- RBAC1: Hierarchical role inheritance with cycle detection
- RBAC2: Static Separation of Duties (SoD) + Cardinality constraints
- RBAC3: Unified RBAC1+RBAC2 model
- Multi-factor authentication (MFA) flow
- Brute-force protection with exponential backoff
- Session lifecycle management (idle/absolute timeout)
- Principle of least privilege
- Defense-in-depth authorization checks
- Dual-approval workflow (four-eyes principle)
- ABAC context-aware policy evaluation

## L3: Engineering Structures (Complete)
- Sorted arrays with binary search O(log N)
- DFS cycle detection (Tarjan 1972) O(V+E)
- Session state machine with 8 states
- Ring buffer for WORM audit log (4096 entries)
- PBKDF2-HMAC-SHA256 key derivation (RFC 8018)
- TOTP algorithm (RFC 6238)
- HMAC-SHA1/SHA256 (RFC 2104)
- xorshift64* CSPRNG for ID generation
- Approval request workflow state machine
- Password history ring buffer (8 entries)
- Policy rule priority ordering

## L4: Engineering Laws/Standards (Complete)
- NIST INCITS 359-2004 (RBAC Standard)
- IEC 62443-3-3 (System Security Requirements)
- IEC 62443-4-2 (Component Security Requirements)
- NIST SP 800-63B (Digital Identity Guidelines)
- NIST SP 800-132 (PBKDF2 Recommendation)
- NIST SP 800-88 (Media Sanitization)
- OWASP ASVS V2.1 (Password Storage)
- OWASP ASVS V3 (Session Management)
- RFC 6238 (TOTP)
- RFC 2104 (HMAC)
- NERC CIP-004-6 (Personnel & Training)
- ISA/IEC 62443 zone-conduit model

## L5: Algorithms/Methods (Complete)
- Binary search O(log N) on sorted role/user arrays
- Tarjan DFS cycle detection O(V+E) for role hierarchy
- PBKDF2 with HMAC-SHA256 (310,000 iterations)
- TOTP computation (RFC 6238 truncation)
- Shannon entropy password strength heuristic
- Constant-time hash comparison
- xorshift64* PRNG (Vigna 2016)
- Recursive permission propagation with visited-set
- Policy rule evaluation with multi-condition AND
- SHA-1 transform (Merkle-Damgard)
- SHA-256 transform (FIPS 180-4)
- BFS role hierarchy closure

## L6: Canonical Problems (Complete)
- Operator login and permission check (example_operator_login.c)
- Engineer download with SoD enforcement (example_engineer_download.c)
- Emergency override with audit trail (example_emergency_override.c)

## L7: Industrial Applications (Partial+)
- Siemens TIA Portal user management (documented)
- Rockwell FactoryTalk Security model
- IEC 62443-3-3 CR 2.1 zone-based authorization
- NERC CIP compliance mapping

## L8: Advanced Topics (Partial+)
- ABAC with context-aware policy evaluation
- Zero-trust architecture patterns for OT
- Behavioral authentication (keystroke dynamics)
- Cryptographic credential rotation

## L9: Research Frontiers (Partial)
- Post-quantum cryptography for ICS authentication
- AI-based behavioral anomaly detection
- Blockchain-based audit trail integrity
