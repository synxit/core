use alloc::string::String;
#[cfg(feature = "std")]
use getrandom::SysRng;
use parking_lot::Mutex;
use rand_core::CryptoRng;

use crate::{
    AuthRequest, DnsResolver, Error, HttpClient, StoredMethod, SynxitAuthUser, TimeBackend,
    UserHandle,
    crypto::{CryptoError, SymmetricKey},
    resolve_synxit_instance,
};

pub struct Client<DNS: DnsResolver, RAND: CryptoRng, HTTP: HttpClient, TIME: TimeBackend> {
    dns_resolver: DNS,
    http_client: HTTP,
    random_backend: Mutex<RAND>,
    time: TIME,
    state: Mutex<Option<ClientState>>,
}

pub struct ClientState {
    auth: SynxitAuthUser,
    master_key: SymmetricKey,
}

impl ClientState {
    pub fn master_key(&self) -> &SymmetricKey {
        &self.master_key
    }

    pub fn auth(&self) -> &SynxitAuthUser {
        &self.auth
    }
}

#[cfg(feature = "std")]
pub const CLIENT: Client<
    ReqwestDoHClient,
    GetRandomBackend,
    ReqwestHttpClient,
    crate::SystemTimeBackend,
> = Client {
    dns_resolver: crate::ReqwestDoHClient,
    http_client: crate::ReqwestHttpClient,
    random_backend: Mutex::new(SysRng),
    time: crate::SystemTimeBackend,
    state: Mutex::new(None),
};

impl<DNS: DnsResolver, RAND: CryptoRng, HTTP: HttpClient, TIME: TimeBackend>
    Client<DNS, RAND, HTTP, TIME>
{
    fn user_handle(&self) -> Result<UserHandle, Error> {
        let state = self.state.lock();
        if let Some(state) = state.as_ref() {
            Ok(*state.auth.user_handle())
        } else {
            Err(Error::Unauthenticated)
        }
    }

    fn master_key(&self) -> Result<SymmetricKey, Error> {
        let state = self.state.lock();
        if let Some(state) = state.as_ref() {
            Ok(state.master_key.clone())
        } else {
            Err(Error::Unauthenticated)
        }
    }

    fn fill_random_bytes(&self, buffer: &mut [u8]) -> Result<(), CryptoError> {
        self.random_backend
            .lock()
            .try_fill_bytes(buffer)
            .map_err(|_| CryptoError::RandomnessGenerationFailed)
    }

    fn get_random_bytes<const N: usize>(&self) -> Result<[u8; N], CryptoError> {
        let mut buffer = [0u8; N];
        self.fill_random_bytes(&mut buffer[..N])?;
        Ok(buffer)
    }

    fn get_time(&self) -> u64 {
        self.time.now()
    }

    fn create_password_auth_request(
        &self,
        user_handle: &UserHandle,
        password: &str,
    ) -> AuthRequest {
        AuthRequest::password(user_handle, password, self.get_time())
    }

    fn create_password_method(
        &self,
        method_name: &str,
        password: &str,
    ) -> Result<StoredMethod, Error> {
        Ok(StoredMethod::new_onetime_password(
            &self.user_handle()?,
            method_name,
            &self.master_key()?,
            password,
            self.get_random_bytes()?,
            self.get_random_bytes()?,
        )?)
    }

    fn create_ontime_password_method(
        &self,
        method_name: &str,
        password: &str,
    ) -> Result<StoredMethod, Error> {
        Ok(StoredMethod::new_onetime_password(
            &self.user_handle()?,
            method_name,
            &self.master_key()?,
            password,
            self.get_random_bytes()?,
            self.get_random_bytes()?,
        )?)
    }

    /// Resolve the synxit instance for a given user handle.
    async fn resolve(&self, user_handle: UserHandle) -> String {
        resolve_synxit_instance(&self.dns_resolver, &self.http_client, &user_handle).await
    }
}
