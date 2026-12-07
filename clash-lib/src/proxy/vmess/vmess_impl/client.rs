use std::{io, sync::OnceLock};

use crate::{
    common::{crypto::AesBlockEncryptor, utils},
    proxy::AnyStream,
    session::SocksAddr,
};

use super::{
    SECURITY_AES_128_GCM, SECURITY_CHACHA20_POLY1305, SECURITY_NONE, Security,
    header, stream,
    user::{self, new_alter_id_list},
};

pub struct VmessClient {
    primary_id: user::ID,
    alter_id_count: u16,
    alter_ids: OnceLock<Vec<user::ID>>,
    auth_id_cipher: Option<AesBlockEncryptor>,
    security: Security,
    is_aead: bool,
}

impl VmessClient {
    pub fn new(
        uuid: &str,
        alter_id: u16,
        security: &str,
    ) -> Result<Self, &'static str> {
        let uuid = uuid::Uuid::parse_str(uuid).map_err(|_| {
            "invalid uuid format, should be xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        })?;

        let security = if security.eq_ignore_ascii_case("chacha20-poly1305") {
            SECURITY_CHACHA20_POLY1305
        } else if security.eq_ignore_ascii_case("aes-128-gcm") {
            SECURITY_AES_128_GCM
        } else if security.eq_ignore_ascii_case("none") {
            SECURITY_NONE
        } else if security.eq_ignore_ascii_case("auto") {
            match std::env::consts::ARCH {
                "x86_64" | "s390x" | "aarch64" => SECURITY_AES_128_GCM,
                _ => SECURITY_CHACHA20_POLY1305,
            }
        } else {
            return Err("invalid security");
        };

        let primary_id = user::new_id(&uuid);
        let is_aead = alter_id == 0;
        let auth_id_cipher =
            is_aead.then(|| header::new_auth_id_cipher(&primary_id.cmd_key));

        Ok(Self {
            primary_id,
            alter_id_count: alter_id,
            alter_ids: OnceLock::new(),
            auth_id_cipher,
            security,
            is_aead,
        })
    }

    fn select_user(&self) -> &user::ID {
        if self.alter_id_count == 0 {
            return &self.primary_id;
        }
        let users = self.alter_ids.get_or_init(|| {
            new_alter_id_list(&self.primary_id, self.alter_id_count)
        });
        let idx = utils::rand_range(0..users.len());
        &users[idx]
    }

    pub async fn proxy_stream(
        &self,
        stream: AnyStream,
        dst: &SocksAddr,
        is_udp: bool,
    ) -> io::Result<AnyStream> {
        let user = self.select_user();
        let stream = stream::VmessStream::new(
            stream,
            user,
            self.auth_id_cipher.as_ref(),
            dst,
            self.security,
            self.is_aead,
            is_udp,
        )
        .await?;

        Ok(AnyStream::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lazy_builds_alter_ids_only_on_first_use() {
        let client = VmessClient::new(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            4,
            "AES-128-GCM",
        )
        .unwrap();
        assert!(!client.is_aead);
        assert!(client.auth_id_cipher.is_none());
        assert!(client.alter_ids.get().is_none());

        let selected = client.select_user();
        let list = client.alter_ids.get().expect("alter_ids initialized");
        assert_eq!(list.len(), 5);
        assert!(list.iter().any(|item| item.uuid == selected.uuid));
    }

    #[test]
    fn aead_client_skips_alter_id_list_allocation() {
        let client = VmessClient::new(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            0,
            "Auto",
        )
        .unwrap();
        assert!(client.is_aead);
        assert!(client.auth_id_cipher.is_some());
        let user = client.select_user();
        assert_eq!(user.uuid, client.primary_id.uuid);
        assert!(client.alter_ids.get().is_none());
    }
}
