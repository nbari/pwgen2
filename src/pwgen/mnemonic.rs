use anyhow::{Context, Result};
use bip39::{Error, Mnemonic, WordCount};

/// Generates a standard BIP-39 mnemonic phrase.
///
/// # Errors
///
/// Returns an error if the requested word count is invalid or mnemonic
/// generation fails.
pub fn generate_mnemonic(word_count: usize) -> Result<String> {
    let count = match word_count {
        12 => Ok(WordCount::Words12),
        15 => Ok(WordCount::Words15),
        18 => Ok(WordCount::Words18),
        21 => Ok(WordCount::Words21),
        24 => Ok(WordCount::Words24),
        _ => Err(Error::BadWordCount(word_count)),
    };
    let mnemonic = count
        .and_then(Mnemonic::generate)
        .context("Failed to generate BIP-39 mnemonic phrase")?;

    Ok(mnemonic.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use bip39::{Language, Mnemonic};

    #[test]
    fn test_generate_mnemonic_default_word_count() -> Result<()> {
        let phrase = generate_mnemonic(12)?;

        assert_eq!(phrase.split_whitespace().count(), 12);
        assert!(Mnemonic::parse_in_normalized(Language::English, &phrase).is_ok());
        Ok(())
    }

    #[test]
    fn test_generate_mnemonic_rejects_invalid_count() {
        assert!(generate_mnemonic(14).is_err());
    }
}
