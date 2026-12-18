# MLS + KVAC Proof of Concept

A Rust experiment exploring end-to-end encrypted group messaging with Messaging Layer Security (MLS), using the OpenMLS library.

## Demonstration

1. Generate credentials and signing keys for two members.
2. Create an MLS group, add a second member, and process the Welcome message.
3. Simulate a credential-based permission check before sending.
4. Create, serialize, process, and decrypt an MLS application message.

## Run

With Rust and Cargo installed:

```bash
cargo run --locked
```

The demonstration lives in `src/main.rs`. Dependencies are declared in `Cargo.toml` and pinned in `Cargo.lock`.

## Important limitations

The KVAC portion is a simplified placeholder. It does not implement a real cryptographic credential, algebraic MAC, or zero-knowledge proof, and its check is not suitable for access control. The MLS example runs locally and does not implement a network delivery service or persistence. This is a learning prototype, not a production messaging system.

The MLS credential and key-package helpers follow the OpenMLS Quick Start approach. See [OpenMLS](https://github.com/openmls/openmls) for the library and documentation.
