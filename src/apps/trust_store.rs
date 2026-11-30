use alloc::vec::Vec;

use crate::{UserHandle, crypto::Fingerprint};

pub struct TrustStore(Vec<(UserHandle, Fingerprint)>);

impl TrustStore {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn add_fingerprint(&mut self, user_handle: UserHandle, fingerprint: Fingerprint) {
        if !self.0.iter().any(|(uh, _)| *uh == user_handle) {
            self.0.push((user_handle, fingerprint));
        }
    }

    pub fn is_trusted(&self, user_handle: &UserHandle, fingerprint: &Fingerprint) -> bool {
        self.0
            .iter()
            .any(|(uh, fp)| uh == user_handle && fp == fingerprint)
    }

    pub fn override_fingerprint(&mut self, user_handle: UserHandle, fingerprint: Fingerprint) {
        if let Some(entry) = self.0.iter_mut().find(|(uh, _)| *uh == user_handle) {
            entry.1 = fingerprint;
        } else {
            self.0.push((user_handle, fingerprint));
        }
    }
}
