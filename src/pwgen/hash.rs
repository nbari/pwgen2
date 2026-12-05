use anyhow::{Context, Result, ensure};
use bcrypt::{DEFAULT_COST, hash, verify};
use pbkdf2::{
    Pbkdf2,
    password_hash::{PasswordHasher, PasswordVerifier},
    phc::PasswordHash,
};
use sha_crypt::ShaCrypt;

pub(crate) fn validate_bcrypt_length(byte_length: usize) -> Result<()> {
    ensure!(
        byte_length <= 72,
        "Bcrypt passwords must be at most 72 bytes"
    );
    Ok(())
}

/// Hashes a password using bcrypt.
///
/// # Errors
///
/// Returns an error if the password exceeds 72 bytes or bcrypt hashing fails.
pub fn hash_bcrypt(password: &str) -> Result<String> {
    validate_bcrypt_length(password.len())?;
    hash(password, DEFAULT_COST).context("Failed to hash password using bcrypt")
}

/// Verifies a password against a bcrypt hash.
///
/// # Errors
///
/// Returns an error if the password exceeds 72 bytes or bcrypt verification fails.
pub fn verify_bcrypt(password: &str, hashed: &str) -> Result<bool> {
    validate_bcrypt_length(password.len())?;
    verify(password, hashed).context("Failed to verify bcrypt password")
}

/// Hashes a password using PBKDF2.
///
/// # Errors
///
/// Returns an error if PBKDF2 hashing fails.
pub fn hash_pbkdf2(password: &str) -> Result<String> {
    let password_hash = Pbkdf2::default()
        .hash_password(password.as_bytes())
        .map_err(|err| anyhow::anyhow!("Failed to hash password using PBKDF2: {err}"))?;

    Ok(password_hash.to_string())
}

/// Verifies a password against a PBKDF2 hash.
///
/// # Errors
///
/// Returns an error if the hash cannot be parsed or verification fails.
pub fn verify_pbkdf2(password: &str, hashed: &str) -> Result<bool> {
    let parsed_hash = PasswordHash::new(hashed)
        .map_err(|err| anyhow::anyhow!("Failed to parse PBKDF2 hash: {err}"))?;

    Ok(Pbkdf2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

/// Hashes a password using SHA-512 crypt.
///
/// # Errors
///
/// Returns an error if SHA-512 crypt parameter creation or hashing fails.
pub fn hash_sha512(password: &str) -> Result<String> {
    let password_hash = ShaCrypt::SHA512
        .hash_password(password.as_bytes())
        .map_err(|err| anyhow::anyhow!("Failed to hash password using SHA-512 crypt: {err}"))?;

    Ok(password_hash.to_string())
}

/// Verifies a password against a SHA-512 crypt hash.
///
/// # Errors
///
/// Returns an error if SHA-512 crypt verification fails.
pub fn verify_sha512(password: &str, hashed: &str) -> Result<bool> {
    Ok(ShaCrypt::SHA512
        .verify_password(password.as_bytes(), hashed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pwgen::{config::PasswordConfig, generate_password};
    use anyhow::Result;

    #[test]
    fn test_hash_bcrypt() -> Result<()> {
        let password = generate_password(&PasswordConfig::alphanumeric(24)?)?;
        let hashed = hash_bcrypt(&password)?;
        assert!(verify_bcrypt(&password, &hashed)?);
        Ok(())
    }

    #[test]
    fn test_bcrypt_length_boundary() -> Result<()> {
        let password = generate_password(&PasswordConfig::alphanumeric(72)?)?;
        let hashed = hash_bcrypt(&password)?;
        assert!(verify_bcrypt(&password, &hashed)?);

        let oversized = format!("{password}€");
        assert!(hash_bcrypt(&oversized).is_err());
        assert!(verify_bcrypt(&oversized, &hashed).is_err());
        Ok(())
    }

    #[test]
    fn test_hash_pbkdf2() -> Result<()> {
        let password = generate_password(&PasswordConfig::alphanumeric(24)?)?;
        let hashed = hash_pbkdf2(&password)?;
        assert!(verify_pbkdf2(&password, &hashed)?);
        Ok(())
    }

    #[test]
    fn test_hash_sha512() -> Result<()> {
        let password = generate_password(&PasswordConfig::alphanumeric(24)?)?;
        let hashed = hash_sha512(&password)?;
        assert!(verify_sha512(&password, &hashed)?);
        Ok(())
    }
}
