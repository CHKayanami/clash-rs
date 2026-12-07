#[cfg(feature = "aws-lc-rs")]
#[path = "aes/aws_lc.rs"]
mod backend;
#[cfg(not(feature = "aws-lc-rs"))]
#[path = "aes/boring.rs"]
mod backend;

pub(crate) use backend::{AesBlockEncryptor, aes_cfb_decrypt, aes_cfb_encrypt};
