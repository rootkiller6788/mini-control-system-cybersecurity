# Course Tree — mini-controller-authentication-rbac

## Prerequisites
- C programming (structs, pointers, arrays)
- Basic cryptography (hash functions, HMAC)
- Operating systems (sessions, time)
- Security fundamentals (CIA triad)

## Dependency Graph
```
binary_search (Knuth TAOCP)
  └── role/user lookup O(log N)
        └── RBAC0: flat role-permission assignment

DFS (Tarjan 1972)
  └── cycle detection
        └── RBAC1: role hierarchy validation

SHA-256 (FIPS 180-4)
  └── HMAC-SHA256 (RFC 2104)
        └── PBKDF2 (RFC 8018)
              └── password hashing
                    └── credential manager

SHA-1 (FIPS 180-1)
  └── HMAC-SHA1 (RFC 2104)
        └── TOTP (RFC 6238)
              └── MFA authentication

xorshift64* (Vigna 2016)
  └── CSPRNG
        └── session ID / salt generation

RBAC1 hierarchy + RBAC2 SoD
  └── RBAC3 authorization
        └── zone/time/context checks (IEC 62443)
              └── rbac_authorize_action

WORM ring buffer
  └── audit log
        └── SHA-256 chain integrity
```

## Knowledge Dependencies
1. C standard library (memcpy, memcmp, strncpy, time, malloc-free)
2. Bitwise operations (permission masks)
3. Sorted array invariants (binary search prerequisite)
4. DFS graph traversal (stack, visited tracking)
5. Merkle-Damgard construction (SHA-1/SHA-256)
6. HMAC construction (key padding, inner/outer hash)
7. PBKDF2 iterative construction
8. TOTP time-based counter with drift tolerance
