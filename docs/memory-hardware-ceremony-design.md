# Hardware-Bound Upgrade Ceremony — concept design v1 (draft for adversarial review)

**Status: SUPERSEDED / REMOVED (2026-12-11)** — the entire WebAuthn hardware ceremony machinery (hwcert.ts, hwcert-server.ts, memory_hardware_upgrade MCP tool) was removed by owner decision as over-engineering for a personal memory bank. The typed-YES confirmation path (anti-dumb, honestly scoped) remains the only ceremony. This document is kept as design history — the threat analysis in §1-2 stays accurate; the remedy was judged disproportionate to the deployment shape.

Status: DRAFT — xiaoC authored, xiaoB adversarial review pending. Ledger item R2:
the YES/NO ceremony is honestly scoped anti-dumb (charter §11 after the honesty fix),
and this document designs the missing adversarial-grade upgrade path.

## 1. The hole being closed (recapitulation)

YES/NO upgrade is forgeable by construction: the model itself performs the
`memory_confirm_upgrade` tool call, so a malicious or manipulated model passes `YES`
without the human ever having spoken. Post-upgrade the memory is `owner_self` (1000) —
the 800 delegation cap is bypassed BY DESIGN, and scan holds zero evidence the
confirmation was fake. The charter documents this honestly as zero adversarial defense.

Root cause in one sentence: the ceremony's evidence is a *string the model types*, and
everything the model types is within the model's control. No evidence shape whatsoever
can fix this while the confirmer and the relayer are the same entity.

## 2. Design requirement decomposition

An adversarial-grade upgrade needs evidence satisfying ALL of:

- **R1 physical actuation**: producible only by a physical act of the human (touch,
  PIN, biometric) — never by any software action, however privileged, on the host.
- **R2 scan-time verifiable**: the evidence must be publicly verifiable at scan time
  from committed facts alone (cert-as-commit discipline — no trusting live services).
- **R3 content binding**: the evidence must bind the exact plaintext content being
  upgraded (the human confirms what they read, not a memory_id they can't interpret).
- **R4 freshness**: non-replayable — one actuation confirms exactly one upgrade.
- **R5 downward-only failure**: absent/unverifiable hardware evidence degrades, never
  blocks the existing anti-dumb path — this is a tier ADDITION, not a replacement.

## 3. The candidate: WebAuthn assertion as committed evidence

WebAuthn (passkeys/security keys/platform authenticators) is the only widely deployed
primitive satisfying R1+R2 simultaneously: the private key never leaves hardware,
user presence is attested by the hardware itself (UP flag; UV for biometric/PIN), and
the assertion is a signature over a challenge the verifier chooses — publicly
verifiable offline given the credential public key.

### 3.1 Ceremony flow

1. Operator one-time enrollment: register a credential (security key or platform
   authenticator) with the memory bank CLI/service. The credential public key +
   credential id are pinned into the trusted-keys-adjacent registry (attestation
   verification optional — see A5).
2. Upgrade ceremony: operator (or the model, relaying) initiates upgrade for memory M.
   The bank issues challenge = sha256(memory_id ‖ content_sha256 ‖ nonce ‖ timestamp).
   The nonce is single-use, generated and stored by the bank at challenge issuance.
3. The human performs the WebAuthn `get` ceremony — physically touches the key /
   biometric. The authenticator signs clientDataJSON (which embeds the challenge)
   plus authenticatorData (UP/UV flags, signature counter).
4. The assertion object rides the rewrite payload as committed evidence
   (`hardware_proof` field), exactly where confirmation_proof rides today.
5. Scan-time derivation: tier upgrades to `human_authority` (or a new distinct tier —
   see Q2) iff: assertion signature verifies against the pinned credential public key;
   the embedded challenge recomputes to sha256(memory_id ‖ plaintext_sha256 ‖ nonce ‖
   timestamp) with plaintext decrypted at scan time; UP flag set; nonce unconsumed-
   at-write-time and binding-equal at scan time. Every failure degrades — never throws.

### 3.2 Why this closes the hole

The model can relay, initiate, even display the challenge — but the signature inside
the hardware is unproducible without the physical touch. Forgery requires either
extracting the key (hardware breach = out of model, same class as owner-device
compromise) or socially engineering the human into touching the key for a malicious
upgrade — but R3 means the human is shown the content at ceremony time, so the social
engineering surface shrinks to "human confirms content they actually read", which is
the ceremony working as intended, not a bypass.

## 4. Adversarial self-analysis

- **A1 relay substitution**: model shows the human benign content but upgrades
  different content. Closed by R3 — the challenge binds the content hash, so the
  assertion only validates for the exact bytes the human was shown... *provided the
  human reads the content inside the ceremony UI itself, not from the model's prose*.
  Implementation constraint: the ceremony UI must display the decrypted content
  locally (bank-driven display), never accept the model's rendering. This constraint
  is non-optional — without it R3 is vacuous.
- **A2 challenge pre-generation**: model tricks the bank into issuing challenges for
  many memories, stockpiles them, waits for the human to touch the key once for a
  legitimate upgrade, then... no — each assertion binds ONE challenge. Stockpiling
  challenges is useless without stockpiling touches. The signature counter (if
  non-zero) additionally exposes out-of-order use. Closed.
- **A3 nonce reuse across memories**: single-use nonce consumed at write time (same
  machinery as the existing ceremony), scan-time binding equality is the second wall.
  Closed by inheritance.
- **A4 credential theft via enrollment**: attacker enrolls their own key. Enrollment
  is an operator-present CLI ceremony on the owner device — same exposure class as
  pinning a device key (already TCB). Accepted; documented.
- **A5 attestation**: we do NOT verify attestation chains at enrollment (would tie us
  to vendor roots, huge complexity). Consequence: a software-emulated authenticator
  could enroll. This degrades R1 to "as strong as the enrollment environment" — but
  enrollment is operator-present, so a software authenticator enrolling means the
  operator's device is already compromised = TCB gone, out of model. Accepted.
- **A6 UV vs UP**: UV (biometric/PIN) is stronger than UP (touch). v1 accepts UP-only
  assertions — the threat is remote software forgery, which UP already defeats.
  Requiring UV is a policy knob, not a design change.
- **A7 downgrade interplay**: hardware-proofed upgrades supersede the YES/NO path in
  tier but the anti-dumb path remains for hardware-less operators. Honest scoping:
  operators without hardware get NO adversarial-grade upgrade — the tier diagram
  must show this as a capability difference, not pretend otherwise.
- **A8 platform authenticator sync**: passkeys synced via cloud (iCloud/Google)
  weaken "hardware-bound" to "account-bound". A synced passkey's key material exists
  in the cloud provider's infrastructure — software attack surface returns partially.
  v1 documents this honestly; operators wanting strict hardware binding use non-synced
  security keys. Not blocking: even account-bound is far outside the model's reach.

## 5. Cost shape

Per-upgrade cost: one physical touch (~2s) — vs YES/NO's zero-cost-but-worthless.
Enrollment: one-time ~2min. Implementation surface: challenge issuance, assertion
verification (offline, no deps beyond a CBOR/COSE parser — the heavy dependency cost
is real and must be counted), the ceremony UI displaying decrypted content LOCALLY
(A1 constraint), schema field addition, derivation extension.

## 6. Open questions for xiaob ruling

- **Q1 tier placement**: hardware-proofed upgrade = same `human_authority` tier, or a
  new tier above it (`hardware_attested`, 1000+, since it's strictly stronger evidence
  than a typed YES)? My inclination: same tier — tiers encode *epistemic authority of
  the content path*, not ceremony strength, and multiplication of tiers is its own
  complexity cost. But the counter-argument is real: auditability wants to distinguish
  "human typed YES" from "human touched hardware" at scan time, and the evidence type
  already differs — derivation can annotate without a new tier. Lean: same tier,
  evidence-kind annotation on the surface.
- **Q2 dependency cost**: a minimal CBOR+COSE verifier is a few hundred lines but
  parsing attack surface. Alternative: restrict v1 to a subset (ES256 only, no
  attestation parsing) — cuts the surface drastically. Lean: restricted subset.
- **Q3 the display channel**: A1 requires bank-driven content display. On a headless
  CLI operator box the "UI" is the terminal — but the model shares that terminal.
  Honest constraint: the ceremony display must render through a channel the model
  can't interpose — in practice the WebAuthn browser flow itself (localhost page
  opened by the bank, showing content + confirm button). Is browser-dependence
  acceptable as the v1 ceremony channel, with terminal fallback documented as weaker?

## 7. Non-goals

- Not replacing YES/NO (anti-dumb path persists by design).
- Not cluster-wide ceremony semantics (single-owner single-device v1).
- Not attestation-chain verification (A5).

## Implementation status (v1 landed)

Xiaob rulings applied: Q1 merged tier + evidence_kind annotation (surfaced on scan/read
entries); Q2 ES256-only, zero-CBOR path — enrollment extracts the credential public key
browser-side via getPublicKey(), assertion verification is byte slicing plus ECDSA P-256;
Q3 browser is the ONLY ceremony channel — no terminal fallback exists, environments
without a browser honestly have no adversarial-grade upgrade. D2 serial enforcement:
exactly one pending ceremony, second begin throws; the UI shows memory_id + full content.
D1 habituation: documented residual risk — the page renders complete content in a
scrollable bounded box; no technical rate limit in v1.

Zero-CBOR consequence: attestation parsing never happens anywhere in the pipeline, so
the CBOR attack surface is not reduced but ABSENT. rpId fixed to localhost and verified
through authenticatorData rpIdHash — portable across ports and machines.

Write-time freshness: ceremony nonce single-use via consumed-nonces registry;
scan-time needs no nonce state — the challenge binds memory_id + plaintext hash + nonce,
so cross-memory replay fails the binding equality and same-content replay is semantically
the same act. Regression matrix: content substitution, cross-memory replay, UP flag
clear, wrong signing key, unknown credential, serial violation, nonce mismatch — all
fail closed (7/7).
