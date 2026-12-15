/-
  TornNoteFormal.PasswordlessAdapter
  Formal Specification of the Post-Quantum Passwordless OAuth 2.0 / OIDC Adapter (v1.0.0):

  1. Models RFC 8693 `handle_token_exchange` over `KleinBottle.transition` with strict
     POST-body binary ingress (`IngressLocation.Body`), structural encoding checks
     (`validEncoding` -> `400 Bad Request`, `GAP-024`), stateless challenge TTL (`GAP-008`, `GAP-018`),
     RFC 7662 `handle_introspect_at` (`300s` token TTL, `GAP-009`), Envoy `/v1/envoy/ext-authz`
     fail-closed semantics (`GAP-006`), and RFC 9964 isolated `AKP` / `OKP` JWKS discovery.
  2. `no_401_403_oracle_on_well_formed_exchange`: Every well-formed `Body` request returns `200`
     with identical wire lengths (`271 B` token, `555 B` challenge, `256 B` scope).
  3. `expired_challenge_twists_to_shadow` (`GAP-008`): Expired challenges twist to `Shadow`
     with zero `registry` mutations.
  4. `expired_or_shadow_token_inactive` (`GAP-009`): Any `Shadow` token or expired token yields
     `active = false` on RFC 7662 introspection.
  5. `envoy_ext_authz_fail_closed` (`GAP-006`): `/v1/envoy/ext-authz` returns `HTTP 200` iff
     `active = true`, and `HTTP 401` whenever `active = false`.
-/

import TornNoteFormal.KleinBottle

namespace TornNoteFormal.PasswordlessAdapter

open TornNoteFormal.KleinBottle

inductive IngressLocation where
  | Body
  | Header
  | Query
  deriving DecidableEq, Repr

structure TokenExchangeRequest where
  aud : Nat
  channel_binding : Nat
  ingress_location : IngressLocation
  validEncoding : Bool
  nonce_fresh : Bool
  nowMs : Nat
  challengeExpiresAtMs : Nat
  vp : KleinInput
  deriving DecidableEq, Repr

structure TokenExchangeResponse where
  http_status : Nat
  opaque_token : OpaqueToken
  next_challenge : Nat
  wire_token_bytes : Nat
  wire_challenge_bytes : Nat
  next_state : KleinState

inductive IntrospectCaller where
  | HonestResourceServer
  | UnauthenticatedBot
  deriving DecidableEq, Repr

structure IntrospectResponse where
  active : Bool
  shadow_payload : Nat
  next_token : Option OpaqueToken
  next_state : KleinState

def isChallengeFresh (req : TokenExchangeRequest) : Bool :=
  req.nonce_fresh && decide (req.nowMs < req.challengeExpiresAtMs)

/-- Normalize adapter exchange input so non-fresh, replayed, or expired challenges force
    the Klein transition onto `Orientation.Shadow` without mutating `NullifierRegistry`. -/
def normalizeAdapterKleinInput (req : TokenExchangeRequest) : KleinInput :=
  { req.vp with validChannel := req.vp.validChannel && isChallengeFresh req }

/-- RFC 8693 `POST /v1/oauth/token` handler routing well-formed `Body` ingress exclusively
    through `KleinBottle.transition` and returning `400 Bad Request` on invalid ingress or
    malformed `grant_type` / `channel_binding` / binary headers (`GAP-024`). -/
def handle_token_exchange (state : KleinState) (req : TokenExchangeRequest) : TokenExchangeResponse :=
  if req.ingress_location == .Body && req.validEncoding then
    let res := transition state (normalizeAdapterKleinInput req)
    {
      http_status := 200
      opaque_token := res.token
      next_challenge := res.synthetic_payload_bytes
      wire_token_bytes := 271
      wire_challenge_bytes := 555
      next_state := res.next_state
    }
  else
    {
      http_status := 400
      opaque_token := {
        orientation := .Shadow
        depth := 0
        claimedC0 := req.vp.claimedC0
        claimedEta := req.vp.eta
        provenanceVerified := false
      }
      next_challenge := 0
      wire_token_bytes := 0
      wire_challenge_bytes := 0
      next_state := state
    }

/-- RFC 7662 `POST /v1/oauth/introspect` handler enforcing `nowMs < tokenExpiresAtMs` (`GAP-009`),
    authenticated RP isolation on `Shadow`, and unauthenticated labyrinth redirection. -/
def handle_introspect_at
    (state : KleinState)
    (caller : IntrospectCaller)
    (tok : OpaqueToken)
    (tokenExpiresAtMs nowMs : Nat) : IntrospectResponse :=
  match caller, tok.orientation with
  | .HonestResourceServer, .Real =>
      if nowMs < tokenExpiresAtMs then
        { active := true, shadow_payload := 0, next_token := none, next_state := state }
      else
        { active := false, shadow_payload := 0, next_token := none, next_state := state }
  | .HonestResourceServer, .Shadow =>
      let step := advance_shadow_session state tok 0
      { active := false, shadow_payload := 0, next_token := some step.token, next_state := step.next_state }
  | .UnauthenticatedBot, .Real =>
      { active := false, shadow_payload := 0, next_token := none, next_state := state }
  | .UnauthenticatedBot, .Shadow =>
      let step := advance_shadow_session state tok 0
      {
        active := false
        shadow_payload := step.synthetic_payload_bytes
        next_token := some step.token
        next_state := step.next_state
      }

/-- Envoy `/v1/envoy/ext-authz` status mapping: strictly fail-closed (`GAP-006`). -/
def handle_envoy_ext_authz (intro : IntrospectResponse) : Nat :=
  if intro.active then 200 else 401

inductive JwkKty where
  | OKP
  | AKP
  deriving DecidableEq, Repr

inductive JwkAlg where
  | EdDSA
  | MLDSA65
  | MLDSA44
  deriving DecidableEq, Repr

inductive JwksEndpoint where
  | LegacyJwks
  | PqcJwks
  deriving DecidableEq, Repr

structure JwkEntry where
  kty : JwkKty
  alg : JwkAlg
  deriving DecidableEq, Repr

def isPqcAlg : JwkAlg → Bool
  | .EdDSA => false
  | .MLDSA65 => true
  | .MLDSA44 => true

def jwksForEndpoint : JwksEndpoint → List JwkEntry
  | .LegacyJwks => [{ kty := .OKP, alg := .EdDSA }]
  | .PqcJwks => [{ kty := .AKP, alg := .MLDSA65 }, { kty := .AKP, alg := .MLDSA44 }]

/-- **Theorem 1 (`no_401_403_oracle_on_well_formed_exchange`):**
    Every well-formed `Body` token-exchange request returns `http_status = 200` and
    identical wire byte dimensions (`271 B` / `555 B`) across `Real` and `Shadow`. -/
theorem no_401_403_oracle_on_well_formed_exchange (state : KleinState) (req : TokenExchangeRequest)
    (hBody : req.ingress_location = .Body) (hEnc : req.validEncoding = true) :
    (handle_token_exchange state req).http_status = 200 ∧
    (handle_token_exchange state req).wire_token_bytes = 271 ∧
    (handle_token_exchange state req).wire_challenge_bytes = 555 ∧
    (handle_token_exchange state req).next_challenge = 256 ∧
    (handle_token_exchange state req).opaque_token.orientation =
      (if isAdmissibleSpend state (normalizeAdapterKleinInput req) then Orientation.Real else Orientation.Shadow) := by
  simp only [handle_token_exchange, hBody, hEnc, transition]
  cases isAdmissibleSpend state (normalizeAdapterKleinInput req) <;> simp

/-- **Theorem 2 (`expired_challenge_twists_to_shadow`, `GAP-008`):**
    Any well-formed `Body` request whose challenge nonce expired (`nowMs >= challengeExpiresAtMs`)
    twists deterministically to `Orientation.Shadow` without mutating `state.registry`. -/
theorem expired_challenge_twists_to_shadow (state : KleinState) (req : TokenExchangeRequest)
    (hBody : req.ingress_location = .Body) (hEnc : req.validEncoding = true)
    (hExp : req.nowMs ≥ req.challengeExpiresAtMs) :
    (handle_token_exchange state req).opaque_token.orientation = .Shadow ∧
    (handle_token_exchange state req).next_state.registry = state.registry := by
  have hNotLt : decide (req.nowMs < req.challengeExpiresAtMs) = false :=
    decide_eq_false (Nat.not_lt_of_ge hExp)
  have hNotAdm : isAdmissibleSpend state (normalizeAdapterKleinInput req) = false := by
    simp [isAdmissibleSpend, normalizeAdapterKleinInput, isChallengeFresh, hNotLt]
  simp [handle_token_exchange, hBody, hEnc, transition, hNotAdm]

/-- **Theorem 3 (`expired_or_shadow_token_inactive`, `GAP-009`):**
    Every `Shadow` token AND every expired token (`nowMs >= tokenExpiresAtMs`) yields
    `active = false` on honest RFC 7662 resource-server introspection. -/
theorem expired_or_shadow_token_inactive (state : KleinState) (tok : OpaqueToken)
    (tokenExpiresAtMs nowMs : Nat)
    (hInvalid : tok.orientation = .Shadow ∨ nowMs ≥ tokenExpiresAtMs) :
    (handle_introspect_at state .HonestResourceServer tok tokenExpiresAtMs nowMs).active = false := by
  rcases hInvalid with hShadow | hExp
  · simp [handle_introspect_at, hShadow]
  · cases hOri : tok.orientation
    · have hNotLt : ¬ (nowMs < tokenExpiresAtMs) := Nat.not_lt_of_ge hExp
      simp [handle_introspect_at, hOri, hNotLt]
    · simp [handle_introspect_at, hOri]

/-- **Theorem 4 (`malformed_or_non_body_request_returns_400`, `GAP-024`):**
    Invalid `grant_type` / malformed `channel_binding` (`validEncoding = false`) or non-`Body`
    ingress rejects with `http_status = 400`, mutates zero registry state, and mints no `Real` token. -/
theorem malformed_or_non_body_request_returns_400
    (state : KleinState) (req : TokenExchangeRequest)
    (hBad : req.ingress_location ≠ .Body ∨ req.validEncoding = false) :
    (handle_token_exchange state req).next_state.registry = state.registry ∧
    (handle_token_exchange state req).opaque_token.orientation ≠ .Real ∧
    (handle_token_exchange state req).http_status = 400 := by
  have hCondFalse : (req.ingress_location == .Body && req.validEncoding) = false := by
    rcases hBad with hLoc | hEnc
    · have hFalse : (req.ingress_location == .Body) = false := beq_false_of_ne hLoc
      simp [hFalse]
    · simp [hEnc]
  simp [handle_token_exchange, hCondFalse]

/-- **Theorem 5 (`envoy_ext_authz_fail_closed`, `GAP-006`):**
    `/v1/envoy/ext-authz` returns `HTTP 200` if and only if `intro.active = true`,
    and `HTTP 401` whenever `active = false` (including all `Shadow` and expired tokens). -/
theorem envoy_ext_authz_fail_closed (intro : IntrospectResponse) :
    (handle_envoy_ext_authz intro = 200 ↔ intro.active = true) ∧
    (intro.active = false → handle_envoy_ext_authz intro = 401) := by
  unfold handle_envoy_ext_authz
  cases intro.active <;> simp

/-- **Theorem 6 (`jwks_pqc_isolation_preserves_legacy_parser`):**
    Legacy JWKS (`/.well-known/jwks.json`) emits zero `AKP` entries, while PQC JWKS
    (`/.well-known/jwks-pqc.json`) exclusively emits `AKP` / `ML-DSA` entries. -/
theorem jwks_pqc_isolation_preserves_legacy_parser :
    (∀ k ∈ jwksForEndpoint .LegacyJwks, k.kty ≠ .AKP ∧ k.kty = .OKP) ∧
    (∀ k ∈ jwksForEndpoint .PqcJwks, k.kty = .AKP ∧ isPqcAlg k.alg = true) := by
  constructor
  · intro k hk
    simp [jwksForEndpoint] at hk
    subst hk
    decide
  · intro k hk
    simp [jwksForEndpoint] at hk
    rcases hk with rfl | rfl <;> decide

end TornNoteFormal.PasswordlessAdapter
