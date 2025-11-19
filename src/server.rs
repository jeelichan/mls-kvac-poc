use crate::mls::MlsBox;
use crate::kvac::{Verifier, Proof, Guard};
use crate::wire::Envelope;

use axum::{Router, routing::post, Json};
use std::sync::{Arc, Mutex};
use anyhow::Result;
use serde::Deserialize;

#[derive(Clone)]
pub struct AppState {
    pub mls: Arc<Mutex<MlsBox>>,
    pub kvac: Arc<Verifier>,
}

#[derive(Deserialize)]
struct CreateGroupReq {
    identity: String,
    proof: Proof,
}

#[derive(Deserialize)]
struct SendReq {
    text: String,
    identity: String,
    proof: Proof,
}

pub async fn run_server() -> Result<()> {
    let key = b"demo-key".to_vec();
    let verifier = Arc::new(Verifier::new(key));

    let mls = Arc::new(Mutex::new(MlsBox::new(b"server")?));

    let state = AppState { mls, kvac: verifier };

    let app = Router::new()
        .route("/create-group", post(create_group))
        .route("/send", post(send_msg))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:4000").await?;
    println!("Server running on http://127.0.0.1:4000");

    axum::serve(listener, app).await?;
    Ok(())
}

async fn create_group(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(req): Json<CreateGroupReq>,
) -> Result<Json<String>, axum::http::StatusCode> {
    let now = now();

    if let Err(e) = state.kvac.verify(
        &Guard::CreateGroup,
        &req.proof,
        now,
    ) {
        eprintln!("KVAC reject: {}", e);
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    let gid = state.mls.lock().unwrap().group_id();
    Ok(Json(hex::encode(gid)))
}

async fn send_msg(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(req): Json<SendReq>,
) -> Result<Json<Envelope>, axum::http::StatusCode> {
    let now = now();

    if let Err(e) = state.kvac.verify(
        &Guard::SendMessage,
        &req.proof,
        now,
    ) {
        eprintln!("KVAC reject: {}", e);
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    let mut mls = state.mls.lock().unwrap();

    let ciphertext = mls.encrypt(req.text.as_bytes()).unwrap();
    let gid = mls.group_id();

    let env = Envelope {
        group_id: gid,
        sender_id: req.identity.into_bytes(),
        body: ciphertext,
        proof: None,
        ts: now,
    };

    Ok(Json(env))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
