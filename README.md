# QSL Attachments

**A research-stage service for opaque encrypted file parts.**

This repository implements the existing QSL encrypted-object service: upload sessions, ciphertext parts, commit, retrieval and local storage recovery. Clients encrypt content before uploading it; this service is not a plaintext file processor.

> [!WARNING]
> Not independently audited or production-ready. The runtime uses one node and one local storage root; it does not establish high availability or public deployment safety.

## How this service fits the messaging research

This service stores encrypted file parts under its own capability and recovery contracts. QSL’s planned **Katzenpost/Pigeonhole (KP)** experiment concerns message exchange. Katzenpost mixes traffic and Pigeonhole provides encrypted message storage and retrieval. Desktop file delivery remains a separate design and integration task.

For a first review, read the [durability and recovery contract](docs/NA-0009_durability_recovery_contract.md). It distinguishes a graceful restart on the same storage root from recovery after a power failure. Those differences matter when interpreting the prototype's file controls. [Project status](https://quantumshieldlabs.org/progress/) · [Desktop interface study](https://quantumshieldlabs.org/preview/)

## Scope

The canonical contracts live in [qsl-protocol](https://github.com/QuantumShieldLabs/qsl-protocol/tree/main/docs/canonical): DOC-CAN-005, DOC-CAN-006 and DOC-CAN-007.

This is the existing separate-service attachment plane. It should not be read as evidence that a proposed successor inline-file design, desktop integration or new delivery architecture is implemented.

## Lifecycle and boundaries

```text
Create session -> Upload encrypted parts -> Inspect status -> Commit -> Fetch
                         |
                         +-> Abort or expire
```

| Boundary | Current contract |
|---|---|
| Authorization | Operator-scoped policy plus per-session/object capabilities; no separate end-user service principal |
| Storage | One local disk root on one node |
| Restart | Graceful same-root restart; startup reconciles retained local artifacts |
| Backup | Cold full-root backup/restore with matching configuration |
| Unsupported assurance | Hot/partial restore, cross-file transactional crash durability and multi-node availability |

Within the single-node contract, graceful same-root restart is in scope. The supported backup shape is a cold full-root backup/restore plus matching service configuration. The limits are explicit: hot/live backup and partial restore remain unsupported. Abrupt power-loss and cross-file transactional durability are not established.

Capabilities authorize specific resources. They are not general account credentials and do not establish a person's identity. Ciphertext storage still exposes operational metadata such as access patterns and object sizes.

## Inspect the implementation

Start with the [service contracts and runbook](START_HERE.md). To run the service tests with the committed dependency versions, use the same command as [CI](.github/workflows/rust.yml) from the repository root.

```sh
cargo test --locked
```

These tests cover the encrypted-object service. Desktop file messaging and the proposed inline-file design require separate evidence. Each result applies to the tested workload and configuration.

## Contribute

Use [CONTRIBUTING.md](CONTRIBUTING.md). Useful reports cover capability scope, quota refusal, recovery, expiry, corrupt/incomplete parts and reproducibility. Use synthetic data and keep secrets out of URLs, screenshots and logs. Follow [SECURITY.md](SECURITY.md) for sensitive findings.

## Related components and license

[Protocol and core](https://github.com/QuantumShieldLabs/qsl-protocol) · [Desktop prototype](https://github.com/QuantumShieldLabs/qsl-desktop) · [Relay](https://github.com/QuantumShieldLabs/qsl-server)

`AGPL-3.0-only`. See [LICENSE](LICENSE).
