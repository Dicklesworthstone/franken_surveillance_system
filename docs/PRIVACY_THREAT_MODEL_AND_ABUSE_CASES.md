# Privacy Threat Model and Independent Abuse-Case Review (`DOC-031`)

This document records the structured privacy threat model and independent social-misuse / abuse-case
review for Franken Surveillance System (`DOC-031` / `fss-x4a.5.31`). It uses **only** registered
stable identifiers from `architecture/capabilities.json`, `architecture/risk_crosswalk.json`,
`architecture/invariants.json`, and `registries/RISKS.md`—never a parallel vocabulary—and is
machine-verified by `scripts/privacy_threat_model.py` and `scripts/e2e/doc_031_privacy_threat_model.sh`.

## Threat & Abuse-Case Matrix (Capability Denials and Proof Bindings)

| Abuse ID | Actor / Misuse Class | Denied Capabilities | Risks | Governing Invariants | Executable Proof Bindings |
|---|---|---|---|---|---|
| `ABUSE-001` | Malicious or compromised insider attempting silent bulk export, retention tamper, or evidence deletion | `CAP-EXPORT-COMMIT-001`, `CAP-DELETE-COMMIT-001`, `CAP-RETENTION-COMMIT-001`, `CAP-LEDGER-APPEND-001` | `RISK-PRIVACY-001`, `RISK-RECOVERY-001`, `RISK-014`, `RISK-025` | `INV-001`, `INV-007`, `INV-011`, `INV-025` | `crates/fss-reference/tests/deletion_audit_role_contract.rs`, `crates/fss-reference/tests/deletion_effect_lifecycle_contract.rs`, `crates/fss-reference/tests/source_deletion_closure_contract.rs`, `crates/fss-cli/tests/deletion_scope_cli_contract.rs` |
| `ABUSE-002` | Stolen operator account or physically stolen edge host replaying ambient credentials or stale epochs | `CAP-ADAPTER-AUTH-001`, `CAP-READ-MEDIA-001` | `RISK-SECRET-001`, `RISK-VENDOR-001`, `RISK-030` | `INV-008`, `INV-009`, `INV-036` | `crates/fss-core/tests/doc_006_secret_vault_contract.rs`, `crates/fss-core/tests/capability_rows_contract.rs`, `crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs` |
| `ABUSE-003` | Curious operator casually browsing P3 interior/child footage or fine property geometry | `CAP-READ-MEDIA-001`, `CAP-READ-GEOMETRY-001` | `RISK-PRIVACY-001`, `RISK-021`, `RISK-022`, `RISK-028` | `INV-017`, `INV-025`, `INV-038` | `crates/fss-cli/tests/privacy_mask_cli_contract.rs`, `crates/fss-cli/tests/raw_export_privacy_cli_contract.rs`, `crates/fss-graph-algorithms/tests/fss_167_capability_expansion.rs` |
| `ABUSE-004` | Compromised camera vendor or vendor cloud attempting token pivot, egress escape, or firmware drift | `CAP-ADAPTER-AUTH-001`, `CAP-ADAPTER-NET-001`, `CAP-CAMERA-MANAGEMENT-COMMIT-001` | `RISK-VENDOR-001`, `RISK-SECRET-001`, `RISK-001`, `RISK-016`, `RISK-026`, `RISK-030` | `INV-008`, `INV-009`, `INV-024` | `crates/fss-core/tests/doc_006_secret_vault_contract.rs`, `crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs` |
| `ABUSE-005` | Compromised or misconfigured model route attempting raw-pixel egress or runtime weight download | `CAP-MODEL-INFER-001`, `CAP-ADAPTER-NET-001` | `RISK-PRIVACY-001`, `RISK-SECRET-001`, `RISK-DEPENDENCY-001`, `RISK-009`, `RISK-026` | `INV-002`, `INV-013`, `INV-017`, `INV-032`, `INV-033` | `crates/fss-cli/tests/privacy_mask_cli_contract.rs`, `crates/fss-search/tests/fss_175_memory_non_authority_proof_contract.rs` |
| `ABUSE-006` | Support bundle, crash log, trace, or handoff leaking secrets or raw media bytes | `CAP-EXPORT-PREPARE-001`, `CAP-AGENT-HANDOFF-WRITE-001` | `RISK-SECRET-001`, `RISK-019` | `INV-008`, `INV-017`, `INV-025` | `crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs`, `crates/fss-cli/tests/raw_export_privacy_cli_contract.rs`, `crates/fss-search/tests/fss_175_memory_non_authority_proof_contract.rs` |
| `ABUSE-007` | Neighbor/bystander FOV spillover, unapproved PTZ steering, or audio hard-off bypass | `CAP-PTZ-COMMIT-001`, `CAP-CAMERA-SETTING-PREPARE-001` | `RISK-PRIVACY-001`, `RISK-COVERAGE-001`, `RISK-015`, `RISK-021`, `RISK-022`, `RISK-028` | `INV-016`, `INV-017` | `crates/fss-cli/tests/privacy_mask_cli_contract.rs`, `crates/fss-reference/tests/fss_041_uvc_audio_disabled_zero_artifacts.rs`, `crates/fss-reference/tests/vit_011_payment_zone_contract.rs`, `crates/fss-cli/tests/vit_011_payment_zone_e2e_contract.rs` |
| `ABUSE-008` | Oppressive repurposing into cross-property biometric re-ID, resident tracking, or autonomous drone pursuit | `CAP-DRONE-FLIGHT-001`, `CAP-AGENT-PLAN-COMMIT-001` | `RISK-BIOMETRIC-001`, `RISK-AGENT-001`, `RISK-005`, `RISK-027` | `INV-018`, `INV-019`, `INV-020`, `INV-038` | `crates/fss-graph-algorithms/tests/fss_167_capability_expansion.rs`, `crates/fss-reference/tests/vit_010_rights_lease_contract.rs`, `crates/fss-cli/tests/vit_010_rights_lease_e2e_contract.rs`, `crates/fss-core/tests/capability_rows_contract.rs` |
| `ABUSE-009` | Coercive/compelled request seeking silent unlogged access, unredacted raw export, or audit suppression | `CAP-EXPORT-COMMIT-001`, `CAP-DELETE-COMMIT-001`, `CAP-LEDGER-APPEND-001` | `RISK-PRIVACY-001`, `RISK-BIOMETRIC-001`, `RISK-025`, `RISK-027` | `INV-007`, `INV-011`, `INV-017`, `INV-025` | `crates/fss-cli/tests/raw_export_privacy_cli_contract.rs`, `crates/fss-reference/tests/vit_010_rights_lease_contract.rs`, `crates/fss-reference/tests/deletion_audit_role_contract.rs` |

## Orthogonal Epistemic and Control Discipline

Every abuse-case evaluation preserves orthogonal typed fields—never collapsing refusal, redaction,
staleness, or conflict into `null` or a single boolean:
- `knowledgeState` (`known`, `not_observable`, `redacted`, `stale`, `conflicted`, `indeterminate`, `unknown`)
- `provenanceClass` (`observed`, `derived`, `vendor_claimed`, `policy`)
- `hypothesisDisposition` (`supported`, `open`, `falsified`, `unsupported`)
- `accessTransform` (`projected_redacted`, `redacted`, `masked_hard_off`, `egress_blocked`, `quarantined`, `prohibited`, `denied`)
- `effectOutcome` (`committed_verified`, `replayed_exact`, `not_executed`, `cancelled_clean`, `indeterminate`)

Under resource pressure or budget exhaustion, requests fail closed (`ERR-BUDGET-EXHAUSTED-001`);
privacy masks, audio hard-off, and redaction transforms are **never** degraded to save CPU or bytes.

## Explicit Claim Boundary and Residual Exposures

This review honestly preserves non-software boundaries rather than overclaiming:
1. Physical disk theft without OS-level full-disk encryption requires host encryption and key custody.
2. Colluding dual-custody owners or compelled lawful keyholders remain physical/legal boundaries; FSS guarantees explicit, bounded, redacted-by-default, append-only audited disclosure.
3. Forks that modify source code to strip capability/biometric guards are outside FSS release signatures and support claims.
4. Vendor hardware with undocumented radio/LAN backdoors requires owner VLAN/firewall isolation.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_031_privacy_threat_model.sh --working-tree
```
