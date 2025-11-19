use std::error::Error;

use openmls::{prelude::{*, tls_codec::*}};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_basic_credential::SignatureKeyPair;

/// Super-simplified KVAC stub just for the PoC.
/// In real life this would be your algebraic-MAC + ZK proof system.
mod kvac {
    #[derive(Debug, Clone)]
    pub struct Proof {
        pub user: String,
        pub group: String,
        pub statement: String,
    }

    pub fn prove_can_send(user: &str, group: &str) -> Proof {
        Proof {
            user: user.to_string(),
            group: group.to_string(),
            statement: format!("user={user} can send in group={group}"),
        }
    }

    pub fn verify(proof: &Proof) -> bool {
        // PoC: always accept if statement contains "can send".
        proof.statement.contains("can send")
    }
}

/// Helper from the OpenMLS Quick Start: create credential + signature keypair and
/// store the key in the provider's storage.
fn generate_credential_with_key(
    identity: Vec<u8>,
    credential_type: CredentialType,
    signature_algorithm: SignatureScheme,
    provider: &impl OpenMlsProvider,
) -> (CredentialWithKey, SignatureKeyPair) {
    let credential = BasicCredential::new(identity);
    let signature_keys =
        SignatureKeyPair::new(signature_algorithm).expect("Error generating a signature key pair.");

    // Store the signature key into the key store so OpenMLS has access to it.
    signature_keys
        .store(provider.storage())
        .expect("Error storing signature keys in key store.");

    (
        CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_keys.public().into(),
        },
        signature_keys,
    )
}

/// Helper from the OpenMLS Quick Start: create a KeyPackageBundle for a user.
fn generate_key_package(
    ciphersuite: Ciphersuite,
    provider: &impl OpenMlsProvider,
    signer: &SignatureKeyPair,
    credential_with_key: CredentialWithKey,
) -> KeyPackageBundle {
    KeyPackage::builder()
        .build(ciphersuite, provider, signer, credential_with_key)
        .expect("Could not create key package")
}

fn main() -> Result<(), Box<dyn Error>> {
    // === 0. Setup provider & ciphersuite ===

    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let provider = &OpenMlsRustCrypto::default();

    // === 1. Identities & credentials (Alice & Bob) ===

    let (alice_cred_with_key, alice_signer) = generate_credential_with_key(
        b"Alice".to_vec(),
        CredentialType::Basic,
        ciphersuite.signature_algorithm(),
        provider,
    );

    let (bob_cred_with_key, bob_signer) = generate_credential_with_key(
        b"Bob".to_vec(),
        CredentialType::Basic,
        ciphersuite.signature_algorithm(),
        provider,
    );

    // Bob prepares a KeyPackage that Alice can fetch from a directory/DS.
    let bob_key_package =
        generate_key_package(ciphersuite, provider, &bob_signer, bob_cred_with_key);

    // === 2. Alice creates an MLS group ===

    let mut alice_group = MlsGroup::new(
        provider,
        &alice_signer,
        &MlsGroupCreateConfig::default(),
        alice_cred_with_key,
    )
    .expect("Could not create Alice's group.");

    println!("[MLS] Alice created a new group with epoch {:?}", alice_group.epoch());

    // === 3. Alice adds Bob to the group ===

    let (commit_msg_out, welcome_out, _group_info) = alice_group
        .add_members(
            provider,
            &alice_signer,
            core::slice::from_ref(bob_key_package.key_package()),
        )
        .expect("Could not add Bob.");

    // In a real system, `commit_msg_out` is fanned out to existing members.
    let _ = commit_msg_out;

    // Merge pending commit locally.
    alice_group
        .merge_pending_commit(provider)
        .expect("Error merging pending commit");

    // Serialize Welcome for Bob
    let serialized_welcome = welcome_out
        .tls_serialize_detached()
        .expect("Error serializing Welcome");

    // Bob deserializes the Welcome as MlsMessageIn
    let mls_message_in = MlsMessageIn::tls_deserialize(&mut serialized_welcome.as_slice())
        .expect("Error deserializing Welcome as MlsMessageIn");

    // Extract the Welcome body
    let welcome = match mls_message_in.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => unreachable!("Expected a Welcome message."),
    };

    // Bob stages join from Welcome (using ratchet tree from Alice)
    let staged_join = StagedWelcome::new_from_welcome(
        provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome");

    // Bob finalizes group join
    let mut bob_group = staged_join
        .into_group(provider)
        .expect("Error creating Bob's group from staged join");

    println!(
        "[MLS] Bob joined the group. Alice members = {}, Bob members = {}",
        alice_group.members().count(),
        bob_group.members().count()
    );
    println!(
        "[MLS] Same epoch after join? {}",
        alice_group.epoch() == bob_group.epoch()
    );

    // === 4. KVAC gate: check proof before allowing Alice to send ===

    let group_label = "demo-group-1";
    let proof = kvac::prove_can_send("Alice", group_label);

    if kvac::verify(&proof) {
        println!("[KVAC] Proof verified ✔ user={} group={}", proof.user, proof.group);
    } else {
        println!("[KVAC] Proof denied ✖ – message not sent.");
        return Ok(());
    }

    // === 5. Alice sends an encrypted application message to Bob ===

    let plaintext = b"Hello Bob, this is MLS + (stub) KVAC PoC".to_vec();
    println!("[APP] Alice plaintext: {}", String::from_utf8_lossy(&plaintext));

    let mls_message_out = alice_group
        .create_message(provider, &alice_signer, &plaintext)
        .expect("Error encrypting application message");

    let ciphertext = mls_message_out
        .tls_serialize_detached()
        .expect("Error serializing ciphertext");

    println!("[APP] Ciphertext length: {} bytes", ciphertext.len());

    // === 6. Bob receives & decrypts the application message ===

    // In a real app, `ciphertext` comes over the network / delivery service.
    let mls_in =
        MlsMessageIn::tls_deserialize_exact(&ciphertext).expect("Could not deserialize message.");

    let protocol_message = mls_in
        .try_into_protocol_message()
        .expect("Could not convert to ProtocolMessage.");

    let processed = bob_group
        .process_message(provider, protocol_message)
        .expect("Error processing incoming message.");

    if let ProcessedMessageContent::ApplicationMessage(app_msg) = processed.into_content() {
        let decrypted = app_msg.into_bytes();
        println!(
            "[APP] Bob decrypted: {}",
            String::from_utf8_lossy(&decrypted)
        );
    } else {
        println!("[APP] Bob got a non-application MLS message.");
    }

    Ok(())
}
