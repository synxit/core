pub trait TimeBackend: Sized + Send + Sync {
    fn now(&self) -> u64;
}

#[cfg(feature = "std")]
pub struct SystemTimeBackend;

#[cfg(feature = "std")]
impl TimeBackend for SystemTimeBackend {
    fn now(&self) -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Clock may have gone backwards")
            .as_secs()
    }
}
