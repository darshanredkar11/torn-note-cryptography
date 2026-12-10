/-
  TornNoteFormal.PasswordlessAdapter
  Formal Specification of the Post-Quantum Passwordless OAuth 2.0 / OIDC Adapter (v0.4.0):

  1. Models RFC 8693 `handle_token_exchange` over `KleinBottle.transition` with strict
     POST-body binary ingress (`IngressLocation.Body`), bounded challenge freshness,
     RFC 7662 `handle_introspect`, and RFC 9964 isolated `AKP` / `OKP` JWKS discovery.
  2. `no_401_403_oracle_on_token_exchange`: Every `Body` request returns `http_status = 200`
     with identical wire lengths (`271 B` token, `555 B` challenge, `256 B` scope) across
     `Orientation.Real` and `Orientation.Shadow`.
  3. `shadow_token_never_active_on_honest_introspect`: Every `Shadow` token yields
     `active = false` on honest RFC 7662 resource-server introspection.
  4. `header_and_query_ingress_never_mutates_registry`: Any `Header` or `Query` ingress
     leaves `state.registry` unchanged and never mints an `Orientation.Real` token.
  5. `jwks_pqc_isolation_preserves_legacy_parser`: `/.well-known/jwks.json` never emits
     `kty = AKP`, while `/.well-known/jwks-pqc.json` exclusively serves `AKP` + `ML-DSA` keys.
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
  nonce_fresh : Bool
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

/-- Normalize adapter exchange input so non-fresh/replayed challenges force the Klein transition
    onto `Orientation.Shadow` without mutating `NullifierRegistry`. -/
def normalizeAdapterKleinInput (req : TokenExchangeRequest) : KleinInput :=
  { req.vp with validChannel := req.vp.validChannel && req.nonce_fresh }

/-- RFC 8693 `POST /v1/oauth/token` handler routing `Body` ingress exclusively through
    `KleinBottle.transition` and rejecting `Header` / `Query` ingress before touching state. -/
def handle_token_exchange (state : KleinState) (req : TokenExchangeRequest) : TokenExchangeResponse :=
  match req.ingress_location with
  | .Body =>
      let res := transition state (normalizeAdapterKleinInput req)
      {
        http_status := 200
        opaque_token := res.token
        next_challenge := res.synthetic_payload_bytes
        wire_token_bytes := 271
        wire_challenge_bytes := 555
        next_state := res.next_state
      }
  | .Header | .Query =>
      {
        http_status := 400
        opaque_token := {
          orientation := .Shadow
          depth := 0
          claimedC0 := req.vp.claimedC0
          claimedEta := req.vp.eta
        }
        next_challenge := 0
        wire_token_bytes := 0
        wire_challenge_bytes := 0
        next_state := state
      }

/-- RFC 7662 `POST /v1/oauth/introspect` handler with authenticated RP isolation on `Shadow`
    and unauthenticated bot labyrinth redirection. -/
def handle_introspect
    (state : KleinState)
    (caller : IntrospectCaller)
    (tok : OpaqueToken) : IntrospectResponse :=
  match caller, tok.orientation with
  | .HonestResourceServer, .Real =>
      { active := true, shadow_payload := 0, next_token := none, next_state := state }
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

/-- **Theorem 1 (`no_401_403_oracle_on_token_exchange`):**
    Every well-formed `Body` token-exchange request returns `http_status = 200` and
    identical wire byte dimensions regardless of whether verification takes `Real` or `Shadow`. -/
theorem no_401_403_oracle_on_token_exchange (state : KleinState) (req : TokenExchangeRequest)
    (hBody : req.ingress_location = .Body) :
    (handle_token_exchange state req).http_status = 200 ∧
    (handle_token_exchange state req).wire_token_bytes = 271 ∧
    (handle_token_exchange state req).wire_challenge_bytes = 555 ∧
    (handle_token_exchange state req).next_challenge = 256 ∧
    (handle_token_exchange state req).opaque_token.orientation =
      (if isAdmissibleSpend state (normalizeAdapterKleinInput req) then Orientation.Real else Orientation.Shadow) := by
  simp only [handle_token_exchange, hBody, transition]
  cases isAdmissibleSpend state (normalizeAdapterKleinInput req) <;> simp

/-- **Theorem 2 (`shadow_token_never_active_on_honest_introspect`):**
    No `Shadow`-oriented token can ever authenticate an honest RFC 7662 resource server. -/
theorem shadow_token_never_active_on_honest_introspect (state : KleinState) (tok : OpaqueToken)
    (hShadow : tok.orientation = .Shadow) :
    (handle_introspect state .HonestResourceServer tok).active = false := by
  simp [handle_introspect, hShadow]

/-- **Theorem 3 (`header_and_query_ingress_never_mutates_registry`):**
    Rejects non-`Body` ingress (`Header` / `Query`) before any `NullifierRegistry` write
    and never mints an `Orientation.Real` token. -/
theorem header_and_query_ingress_never_mutates_registry
    (state : KleinState) (req : TokenExchangeRequest)
    (hNotBody : req.ingress_location ≠ .Body) :
    (handle_token_exchange state req).next_state.registry = state.registry ∧
    (handle_token_exchange state req).opaque_token.orientation ≠ .Real ∧
    (handle_token_exchange state req).http_status = 400 := by
  cases hLoc : req.ingress_location with
  | Body => exact absurd hLoc hNotBody
  | Header => simp [handle_token_exchange, hLoc]
  | Query => simp [handle_token_exchange, hLoc]

/-- **Theorem 4 (`jwks_pqc_isolation_preserves_legacy_parser`):**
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
