use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::v3::crypto::{
    decrypt, derive_vault_key, encrypt, hash_password, random_bytes, verify_password, EncryptedBlob,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub salt: Vec<u8>,
    pub admin_hash: String,
    pub wrapped_key_nonce: Vec<u8>,
    pub wrapped_key_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeVaultFile {
    pub wrapped_key_nonce: Vec<u8>,
    pub wrapped_key_ciphertext: Vec<u8>,
}

pub struct Vault {
    master_key: Zeroizing<[u8; 32]>,
}

impl Vault {
    pub fn create(
        admin_password: &str,
    ) -> Result<(Self, VaultFile, RuntimeVaultFile, Zeroizing<[u8; 32]>)> {
        let salt = random_bytes(16);
        let admin_key = derive_vault_key(admin_password, &salt)?;
        let master = random_bytes(32);
        let mut master_key = Zeroizing::new([0u8; 32]);
        master_key.copy_from_slice(&master);
        let wrapped_admin = encrypt(&admin_key, &master)?;

        let machine = random_bytes(32);
        let mut machine_key = Zeroizing::new([0u8; 32]);
        machine_key.copy_from_slice(&machine);
        let wrapped_runtime = encrypt(&machine_key, &master)?;

        Ok((
            Self { master_key },
            VaultFile {
                salt,
                admin_hash: hash_password(admin_password)?,
                wrapped_key_nonce: wrapped_admin.nonce,
                wrapped_key_ciphertext: wrapped_admin.ciphertext,
            },
            RuntimeVaultFile {
                wrapped_key_nonce: wrapped_runtime.nonce,
                wrapped_key_ciphertext: wrapped_runtime.ciphertext,
            },
            machine_key,
        ))
    }

    pub fn unlock(admin_password: &str, file: &VaultFile) -> Result<Self> {
        if !verify_password(&file.admin_hash, admin_password) {
            anyhow::bail!("invalid vault password");
        }
        let admin_key = derive_vault_key(admin_password, &file.salt)?;
        Self::from_wrapped(
            &admin_key,
            &file.wrapped_key_nonce,
            &file.wrapped_key_ciphertext,
        )
    }

    pub fn unlock_runtime(machine_key: &[u8; 32], file: &RuntimeVaultFile) -> Result<Self> {
        Self::from_wrapped(
            machine_key,
            &file.wrapped_key_nonce,
            &file.wrapped_key_ciphertext,
        )
    }

    fn from_wrapped(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Self> {
        let master = decrypt(key, nonce, ciphertext).context("unlock vault master key")?;
        if master.len() != 32 {
            anyhow::bail!("invalid vault master key");
        }
        let mut master_key = Zeroizing::new([0u8; 32]);
        master_key.copy_from_slice(&master);
        Ok(Self { master_key })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncryptedBlob> {
        encrypt(&self.master_key, plaintext)
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        decrypt(&self.master_key, nonce, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_for_admin_and_runtime() {
        let (vault, admin_file, runtime_file, machine_key) = Vault::create("admin").unwrap();
        let encrypted = vault.encrypt(b"valley-password").unwrap();

        let unlocked = Vault::unlock("admin", &admin_file).unwrap();
        assert_eq!(
            unlocked
                .decrypt(&encrypted.nonce, &encrypted.ciphertext)
                .unwrap(),
            b"valley-password"
        );
        assert!(Vault::unlock("wrong", &admin_file).is_err());

        let runtime = Vault::unlock_runtime(&machine_key, &runtime_file).unwrap();
        assert_eq!(
            runtime
                .decrypt(&encrypted.nonce, &encrypted.ciphertext)
                .unwrap(),
            b"valley-password"
        );
    }
}
