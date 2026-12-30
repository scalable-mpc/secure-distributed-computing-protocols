use std::{sync::Arc};

use crypto::hash::verf_mac;
use types::WrapperMsg;

use crate::{context::Context, msg::ProtMsg};

impl Context{
    pub fn check_proposal(&self,wrapper_msg: Arc<WrapperMsg<ProtMsg>>) -> bool {
        // validate MAC
        let byte_val = bincode::serialize(&wrapper_msg.protmsg).expect("Failed to serialize object");
        let sec_key = match self.sec_key_map.get(&wrapper_msg.clone().sender) {
            Some(val) => {val},
            None => {panic!("Secret key not available, this shouldn't happen")},
        };
        if !verf_mac(&byte_val,&sec_key.as_slice(),&wrapper_msg.mac){
            log::warn!("MAC Verification failed.");
            return false;
        }
        true
    }
    /**
     * Message deserialization happens here. Message is deserialized and passed to the appropriate handling function. 
     */
    pub(crate) async fn process_msg(&mut self, wrapper_msg: WrapperMsg<ProtMsg>){
        log::debug!("Received protocol msg: {:?}",wrapper_msg);
        let msg = Arc::new(wrapper_msg.clone());
        if self.check_proposal(msg){
            // The MAC proves the sender of the message, not the sender that a
            // vote names.
            let sender = wrapper_msg.sender;
            match wrapper_msg.clone().protmsg {
                ProtMsg::FinBinAAEcho(val, _, leader_round,baa_round) =>{
                    self.process_baa_echo(val, sender, leader_round,baa_round).await;
                },
                ProtMsg::FinBinAAEcho2(val, _, leader_round,baa_round) =>{
                    self.process_baa_echo2(val, sender, leader_round,baa_round).await;
                },
                ProtMsg::FinBinAAEcho3(val, _, leader_round,baa_round) =>{
                    self.process_baa_echo3(val, sender, leader_round,baa_round).await;
                },
                ProtMsg::BBACoin(leader_round,baa_round, signature, _) =>{
                    self.process_coin_share(signature, sender, leader_round,baa_round).await;
                },
                ProtMsg::Decided(val, instance_id) =>{
                    self.process_decided(val, sender, instance_id).await;
                }
            }
        }
        else {
            log::warn!("MAC Verification failed for message {:?}",wrapper_msg.protmsg);
        }
    }
}