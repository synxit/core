// no_std if std feature is not enabled
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

mod apps;
mod auth;
mod backend;
mod blob;
mod client;
pub mod crypto;
pub mod default;
mod error;
pub mod utils;
pub use {auth::*, backend::*, error::*};

pub const ASCII_ART: &str = r#"
                                                  88
                                                  ""    ,d
                                                        88
,adPPYba,  8b       d8  8b,dPPYba,   8b,     ,d8  88  MM88MMM
I8[    ""  `8b     d8'  88P'   `"8a   `Y8, ,8P'   88    88
 `"Y8ba,    `8b   d8'   88       88     )888(     88    88
aa    ]8I    `8b,d8'    88       88   ,d8" "8b,   88    88,
`"YbbdP"'      Y88'     88       88  8P'     `Y8  88    "Y888
               d8'
              d8'       "#;
