# Reliance, data-processing and SLA language

**Status: TEMPLATE for counsel, not executed legal text.** This states, in
plain terms, what Swarrm attests and what it does not, so a relying party
understands the boundary before depending on an evidence artifact. The
binding contractual/DPA/SLA wording is finalised with counsel before any
signature; nothing here is a warranty.

## What Swarrm attests today

- **Base E1 technical integrity:** named receipts, their key-log history,
  inclusion/consistency proofs and checkpoint chain recompute from the bundle.
  This is the maximum level awarded by an offline run.
- **Explicit live E2:** a displayed receipt earns E2 only when a covering
  checkpoint is re-read from Base mainnet or the Base Sepolia test network during that verification run
  and its RFC 3161 token chains to a TSA root the relying party supplied out of
  band. Bundle-carried anchor or trust material is insufficient.
- **Cumulative E3:** E3 requires the complete E2 basis plus issuer and recorder
  signatures, an active authenticated-log registration under the non-issuer
  `recorder` role, and the same recorder key supplied out of band by the relying
  party. Recorder possession without E2 remains a fact and awards no level.
- No assurance mark, offline E2/E3 label or qualified-timestamp label ships.
  These post-action levels are separate from Counterparty Assurance v1, which
  is CWT/COSE-only and can verify identity,
  proof-bearing authority, exact-action binding and durable replay requirements,
  but every otherwise favourable result is
  `INDETERMINATE/PASS_NOT_ENABLED` with `should_execute=false`.

## What Swarrm does NOT attest

- **The truth of the underlying action or of a colluding/compromised accepted
  source.** Corroboration proves correspondence, not reality; collusion across
  every named source is an explicit, stated residual.
- **Hidden reasoning**, or any activity outside the bound source/coverage scope.
- **Legal admissibility, statutory audit, an insurance decision, or
  enforceability of any guarantee.** Swarrm proves the named parties signed the
  artifacts; it never asserts a guarantee is legally enforceable.
- **A qualified timestamp** unless a currently-valid, trust-listed qualified TSP
  issued it. Development and staging tokens are labelled non-qualified.
- **An external existed-by time, origin identity, counterparty independence, or
  legal/audit conclusion** merely because an E1 bundle verifies. E2 establishes
  the bounded existed-by fact only under the explicit live profile above; the
  other claims still require independently supplied trust material and
  human/contextual judgment. E3 proves control of a named recorder key, not the
  recorder's legal or organisational independence.
- **Future conduct, action outcome, Node/source/coverage/history, or later
  evidence creation** merely because a Counterparty Assurance presentation
  verifies. Those are outside the v1 verdict; Counterparty Assurance cannot
  authorize execution while favourable `PASS` is not enabled.

## Data-processing posture

- **Customer-controlled capture option.** With the recorder or Node, raw
  actions, source records, credentials and nonces remain in the customer
  boundary; only salted commitments and minimum provenance leave it. The hosted
  gateway relays payloads in transit and keeps encrypted nonces in its managed
  tenant vault, so it is not the customer-exclusive custody option.
- **The managed evidence store does not persist model/business payload bodies.**
  The hosted gateway necessarily handles those bytes in transit; the evidence
  log retains commitments and bounded operational metadata, and the encrypted
  tenant vault retains commitment nonces. Metadata can itself be sensitive.
- **The customer can export retained evidence without an entitlement gate.**
  Historical local verification and bounded export remain free. Swarrm fails
  closed rather than returning a partial bundle when mandatory state closure or
  response bounds cannot be met. A long-running log uses the declared sparse
  checkpoint-proof profile: the producer validates its complete stored hash
  chain and carries genesis, head, and the earliest anchored/timestamped
  checkpoint relevant to each carried entry. The verifier states that omitted
  intermediate checkpoint history was not carried. A signed export
  manifest authenticates the carried receipt set; it does not prove that every
  relevant action was captured or selected by the producer.

## Availability

The evidence-capture plane is **fail-open** where configured that way: its
availability need not be a liveness dependency of the customer's action, but a
failure can create an explicit evidence gap. The Microsoft 365 governed count
profile requires signed permission and retained intent/submission evidence
before forwarding; unavailable admission blocks that call. Counterparty Assurance is a
separate, deliberately fail-closed decision boundary: a cached, valid,
unexpired ASA remains locally checkable, while inability to obtain a required
new ASA means no valid presentation. In the current product release, even a
favourable candidate cannot authorize execution.

## EU AI Act Article 12, in the Act's own vocabulary

**Readiness mapping, not certification and not a legal conclusion.** Nothing
below is advice or a warranty; the counsel caveat at the top of this document
governs every sentence in it.

Article 12 of Regulation (EU) 2024/1689 requires high-risk AI systems to allow
for the **automatic recording of events (logs) over the lifetime of the
system**. Stated in those terms, and only as far as the mechanism actually
reaches:

- **Automatic recording, over the lifetime.** Consequential agent events are
  recorded as signed receipts at the moment they occur, by the capture path
  rather than by an operator action. Capture can fail open with an explicit
  evidence gap. Governed call permission is a separate pre-forward boundary;
  a missing receipt must never be treated as proof that an action occurred.
- **Traceability appropriate to the intended purpose.** Each receipt binds the
  actor, the action type, its ordering position and its declared context, and
  sessions link related events, so a reviewer can follow one action from intent
  to outcome rather than inferring it.
- **Tamper-evidence.** Records are append-only and bound into a checkpoint
  chain with inclusion and consistency proofs, so alteration or removal of an
  earlier record is detectable by recomputation from the artifact alone. This
  is the property Article 12 does not name but every use of a log depends on.
- **Retention and system classification are outside this mapping.** Article 12
  concerns logging capabilities; Articles 19(1) and 26(6) address retention by
  providers and deployers. The selected records cannot prove continued storage,
  completeness of the underlying population or applicability to a deployment.
  `packs/ai_act.json` v1 therefore marks `art19_26_retention` and the specific
  logging requirements in `art12_3_biometric_logging` OUT OF SCOPE. A record count
  or timestamp span does not establish either requirement.

**Correction, 2026-10-25.** Earlier text attributed a class-specific 24-month
retention duty to Article 12 and asserted application dates under Regulation
(EU) 2026/1744. Those claims are withdrawn here: the reviewed primary sources
support the logging/retention distinction, but this review did not substantiate
those additional assertions. No replacement application date is asserted.
Check the [Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng),
[Article 12](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12),
[Article 19](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19) and
[Article 26](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26)
against the deployment's applicable law. Practitioner review remains open.

**Where to check the evidence.** Generate the framework pack from a verified
bundle. Matched rows remain SUPPORTED — POPULATION UNPROVEN, unmatched in-scope
rows are gaps, and unmappable obligations remain OUT OF SCOPE. No row establishes
that a legal control is satisfied or that a regulator has agreed.

## Residual risks (stated precisely)

Accepted-source collusion; exclusive use of an extracted key after the original
goes silent (undetectable without `HARDWARE_ATTESTED` custody); a customer
lying to its own agent upstream of capture; key compromise before it is
witnessed as revoked; bounded-checkpoint freshness and replay-store
availability for Counterparty Assurance; sparse bundles not carrying
intermediate checkpoint history; loss of an old organisation root
without a pre-authorized successor; and relying-party anchor redistribution
after a dual-signed root rotation while favourable `PASS` is disabled. See
`docs/THREAT_MODEL.md` for the adversary-by-adversary boundary and
`SPEC/verified-action-v1.md` for the fixture-anchored derivation rules the
withdrawn mark's limitations reduced to.
