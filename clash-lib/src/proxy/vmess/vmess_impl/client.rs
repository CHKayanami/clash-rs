use std::io;
use uuid::Uuid;

use crate::{
    common::{crypto::AesBlockEncryptor, utils},
    proxy::AnyStream,
    session::SocksAddr,
};

use super::{
    Security, VmessStream, header,
    user::{ID, new_alter_id_list, new_id},
};

enum Auth {
    Aead { id: ID, cipher: AesBlockEncryptor },
    Legacy(Vec<ID>),
}

pub struct VmessClient {
    auth: Auth,
    security: Security,
}

impl VmessClient {
    pub fn new(
        uuid: &str,
        alter_id: u16,
        security: &str,
    ) -> Result<Self, &'static str> {
        let uuid = Uuid::parse_str(uuid).map_err(|_| {
            "invalid uuid format, should be xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        })?;

        let security = if security.eq_ignore_ascii_case("chacha20-poly1305") {
            Security::ChaCha20Poly1305
        } else if security.eq_ignore_ascii_case("aes-128-gcm") {
            Security::Aes128Gcm
        } else if security.eq_ignore_ascii_case("none") {
            Security::None
        } else if security.eq_ignore_ascii_case("auto") {
            match std::env::consts::ARCH {
                "x86_64" | "s390x" | "aarch64" => Security::Aes128Gcm,
                _ => Security::ChaCha20Poly1305,
            }
        } else {
            return Err("invalid security");
        };

        let id = new_id(&uuid);
        let auth = if alter_id == 0 {
            let cipher = header::new_auth_id_cipher(&id.cmd_key);
            Auth::Aead { id, cipher }
        } else {
            Auth::Legacy(new_alter_id_list(&id, alter_id))
        };
        Ok(Self { auth, security })
    }

    pub async fn proxy_stream(
        &self,
        stream: AnyStream,
        dst: &SocksAddr,
        is_udp: bool,
    ) -> io::Result<AnyStream> {
        let (user, cipher) = match &self.auth {
            Auth::Aead { id, cipher } => (id, Some(cipher)),
            Auth::Legacy(users) => {
                let idx = utils::rand_range(0..users.len());
                (&users[idx], None)
            }
        };
        let stream = VmessStream::new(
            stream, user, cipher, dst, self.security, is_udp,
        )
        .await?;

        Ok(AnyStream::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_includes_primary_and_alter_ids() {
        let client = VmessClient::new(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            4,
            "AES-128-GCM",
        )
        .unwrap();
        let Auth::Legacy(users) = client.auth else {
            panic!("expected legacy authentication");
        };
        assert_eq!(users.len(), 5);
        assert_eq!(users[4].uuid.to_string(), "b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(client.security, Security::Aes128Gcm);
    }

    #[test]
    fn aead_client_skips_alter_id_list_allocation() {
        let client = VmessClient::new(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            0,
            "Auto",
        )
        .unwrap();
        assert!(matches!(client.auth, Auth::Aead { .. }));
    }
}
