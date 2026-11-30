use crate::{StoredMethod, auth::UserHandle};

pub struct RegisterRequest {
    user_handle: UserHandle,
    auth_method: StoredMethod,
}
