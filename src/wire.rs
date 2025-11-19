use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct Envelope {
    pub group_id: Vec<u8>,
    pub sender_id: Vec<u8>,
    pub body: Vec<u8>,
    pub proof: Option<crate::kvac::Proof>,
    pub ts: u64,
}
