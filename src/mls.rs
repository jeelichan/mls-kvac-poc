use anyhow::Result;

use openmls::prelude::*;
use openmls_basic_credential::BasicCredential;
use openmls_traits::OpenMlsProvider;
use openmls_rust_crypto::OpenMlsRustCrypto;

pub struct MlsBox {
    provider: OpenMlsRustCrypto,
    group: MlsGroup,
}

impl MlsBox {
    pub fn new(identity: &[u8]) -> Result<Self> {
        let provider = OpenMlsRustCrypto::default();

        let cred = BasicCredential::new(identity.to_vec());
        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

        let keypair = provider
            .signature_key_store()
            .generate::<openmls_traits::types::SignatureKeyPair>(ciphersuite.signature_algorithm())
            .unwrap();

        let credential_with_key = CredentialWithKey {
            credential: cred.clone().into(),
            signature_key: keypair.public().into(),
        };

        let group_config = MlsGroupConfig::builder()
            .ciphersuite(ciphersuite)
            .wire_format_policy(WireFormatPolicy::default())
            .build();

        let group = MlsGroup::new(
            &provider,
            &group_config,
            credential_with_key,
        )?;

        Ok(Self { provider, group })
    }

    pub fn group_id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let msg = self.group.create_message(&self.provider, plaintext)?;
        Ok(msg.to_bytes()?)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mls_in = MlsMessageIn::tls_deserialize_exact(ciphertext)?;
        let processed = self.group.process_message(&self.provider, mls_in)?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok(app.into_bytes())
            }
            _ => anyhow::bail!("not an application message"),
        }
    }
}
