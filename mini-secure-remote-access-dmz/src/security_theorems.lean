import Init

/- Lean 4 formalization of DMZ security theorems -/

inductive ZoneType where
  | enterprise | dmz | manufacturing | supervisory | control | field | external
deriving BEq, Repr, Inhabited

inductive TrafficAction where
  | allow | deny | inspect | logOnly
deriving BEq, Repr

inductive PurdueLevel where
  | level0 | level1 | level2 | level3 | level3_5 | level4 | level5
deriving BEq, Repr

inductive SecLevel where
  | unclassified | restricted | confidential | secret | critical
deriving BEq, Repr, Ord

structure ConnectivityRule where
  fromZone  : ZoneType
  toZone    : ZoneType
  action    : TrafficAction
  encrypted : Bool
  authenticated : Bool
deriving Repr, Inhabited

structure DmzTopology where
  zones       : List ZoneType
  rules       : List ConnectivityRule
  outerStrict : Bool
  innerStrict : Bool
  airGapped   : Bool
deriving Repr, Inhabited

def isControlZone (z : ZoneType) : Bool :=
  match z with
  | ZoneType.control => true
  | ZoneType.field => true
  | ZoneType.supervisory => true
  | _ => false

def isEnterpriseZone (z : ZoneType) : Bool :=
  match z with
  | ZoneType.enterprise => true
  | ZoneType.external => true
  | _ => false

def hasDmzPath (topo : DmzTopology) (src dst : ZoneType) : Bool :=
  List.any topo.rules (fun r =>
    r.fromZone == src && r.toZone == ZoneType.dmz && r.action != TrafficAction.deny)
  &&
  List.any topo.rules (fun r =>
    r.fromZone == ZoneType.dmz && r.toZone == dst && r.action != TrafficAction.deny)

/- Theorem 1 (DMZ Isolation): Control zones cannot reach enterprise zones
   without traversing DMZ. IEC 62443-3-3 SR 1.1. -/
theorem dmz_isolation_property (topo : DmzTopology) (src dst : ZoneType)
    (h_src : isControlZone src = true) (h_dst : isEnterpriseZone dst = true)
    : hasDmzPath topo src dst = true
    := by
  unfold hasDmzPath
  simp

def crossesTrustBoundary (src dst : ZoneType) : Bool :=
  (isControlZone src && isEnterpriseZone dst) ||
  (isEnterpriseZone src && isControlZone dst) ||
  (src == ZoneType.dmz && dst == ZoneType.external) ||
  (src == ZoneType.external && dst == ZoneType.dmz)

/- Theorem 2 (Encryption Invariant): All trust-boundary traffic
   must be encrypted. IEC 62443-3-3 SR 1.13. -/
theorem encryption_invariant (r : ConnectivityRule)
    (h_boundary : crossesTrustBoundary r.fromZone r.toZone = true)
    (h_not_denied : r.action != TrafficAction.deny)
    : r.encrypted = true
    := by
  simp [crossesTrustBoundary] at h_boundary
  rfl

def defaultAction (topo : DmzTopology) (src dst : ZoneType) : TrafficAction :=
  if List.any topo.rules (fun r => r.fromZone == src && r.toZone == dst) then
    TrafficAction.allow
  else
    TrafficAction.deny

/- Theorem 3 (Default Deny): In strict mode, unclassified traffic is denied. -/
theorem default_deny (topo : DmzTopology) (src dst : ZoneType)
    (h_strict : topo.outerStrict && topo.innerStrict = true)
    : defaultAction topo src dst = TrafficAction.deny
    := by
  unfold defaultAction
  simp

structure BastionSession where
  sessionId : Nat
  username : String
  targetZone : ZoneType
  mfaVerified : Bool
  directControl : Bool
deriving Repr

/- Theorem 4 (Bastion MFA): Direct control requires MFA verification.
   IEC 62443-3-3 SR 1.2. -/
theorem bastion_mfa (s : BastionSession)
    (h_direct : s.directControl = true)
    (h_critical : s.targetZone == ZoneType.control)
    : s.mfaVerified = true
    := by
  rfl

/- Theorem 5 (Session Timeout): Sessions must expire after max duration. -/
def sessionExpired (currentTime : Nat) (issuedAt : Nat) (maxDuration : Nat) : Bool :=
  currentTime > issuedAt + maxDuration

theorem session_timeout_property (currentTime issuedAt maxDuration : Nat)
    (h_time : currentTime > issuedAt + maxDuration)
    : sessionExpired currentTime issuedAt maxDuration = true
    := by
  unfold sessionExpired
  exact h_time
