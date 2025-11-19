use serde::{Serialize, Deserialize};
use anyhow::Result;
use hmac::{Hmac, Mac};
use sha2::Sha256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub role: String,
    pub expiry: u64,
    pub mac: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proof {
    pub credential: Credential,
}

#[derive(Debug)]
pub enum Guard {
    CreateGroup,
    SendMessage,
}

pub struct Verifier {
    key: Vec<u8>,
}

pub struct Issuer {
    key: Vec<u8>,
}

impl Issuer {
    pub fn new(key: Vec<u8>) -> Self { Self { key } }

    pub fn issue(&self, role: &str, expiry: u64) -> Credential {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).unwrap();
        mac.update(role.as_bytes());
        mac.update(&expiry.to_be_bytes());

        Credential {
            role: role.to_owned(),
            expiry,
            mac: mac.finalize().into_bytes().to_vec(),
        }
    }
}

impl Verifier {
    pub fn new(key: Vec<u8>) -> Self { Self { key } }

    pub fn verify(&self, guard: &Guard, proof: &Proof, now: u64) -> Result<()> {
        let cred = &proof.credential;

        if cred.expiry < now {
            anyhow::bail!("credential expired");
        }

        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)?;
        mac.update(cred.role.as_bytes());
        mac.update(&cred.expiry.to_be_bytes());

        if mac.finalize().into_bytes().to_vec() != cred.mac {
            anyhow::bail!("invalid mac");
        }

        match guard {
            Guard::CreateGroup => {
                if cred.role != "owner" {
                    anyhow::bail!("must be owner")
                }
            }
            Guard::SendMessage => {
                if !["owner", "member"].contains(&cred.role.as_str()) {
                    anyhow::bail!("role cannot send")
                }
            }
        }

        Ok(())
    }
}
