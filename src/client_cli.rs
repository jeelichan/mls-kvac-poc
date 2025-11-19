use clap::{Parser, Subcommand};
use anyhow::Result;
use reqwest::blocking::Client;

use crate::kvac::{Issuer, Proof};
use crate::wire::Envelope;

#[derive(Parser)]
pub struct Opts {
    #[arg(long, default_value = "http://127.0.0.1:4000")]
    pub server: String,

    #[arg(long, default_value = "owner")]
    pub role: String,

    #[arg(long, default_value = "client-a")]
    pub identity: String,

    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand)]
pub enum Command {
    CreateGroup,
    Send { text: String },
}

pub fn run_client() -> Result<()> {
    let opts = Opts::parse();
    let issuer = Issuer::new(b"demo-key".to_vec());

    let expiry = now() + 3600;
    let cred = issuer.issue(&opts.role, expiry);

    let proof = Proof { credential: cred };
    let client = Client::new();

    match &opts.cmd {
        Command::CreateGroup => {
            #[derive(serde::Serialize)]
            struct Req { identity: String, proof: Proof }

            let res = client
                .post(format!("{}/create-group", opts.server))
                .json(&Req {
                    identity: opts.identity.clone(),
                    proof,
                })
                .send()?;

            println!("Status: {}", res.status());
        }

        Command::Send { text } => {
            #[derive(serde::Serialize)]
            struct Req { text: String, identity: String, proof: Proof }

            let res = client
                .post(format!("{}/send", opts.server))
                .json(&Req {
                    text: text.clone(),
                    identity: opts.identity.clone(),
                    proof,
                })
                .send()?;

            println!("Status: {}", res.status());

            if res.status().is_success() {
                let env: Envelope = res.json()?;
                println!("Ciphertext len = {}", env.body.len());
            }
        }
    }

    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
