use anyhow::{Context, Result};
use rand::distributions::{Distribution, Uniform};
use rand::rngs::OsRng;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ID_LEN: usize = 4;

pub fn is_valid_id(value: &str) -> bool {
    value.len() == ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

pub fn generate_id() -> String {
    let distribution = Uniform::new(0, ALPHABET.len());
    let mut rng = OsRng;
    let mut id = String::with_capacity(ID_LEN);
    for _ in 0..ID_LEN {
        id.push(ALPHABET[distribution.sample(&mut rng)] as char);
    }
    id
}

pub fn generate_unique_id<F>(mut exists: F) -> Result<String>
where
    F: FnMut(&str) -> Result<bool>,
{
    for _ in 0..4096 {
        let id = generate_id();
        if !exists(&id).with_context(|| format!("failed to check id collision for {id}"))? {
            return Ok(id);
        }
    }
    anyhow::bail!("failed to allocate a unique client id")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_four_uppercase_or_digits() {
        for _ in 0..100 {
            let id = generate_id();
            assert!(is_valid_id(&id), "{id}");
        }
    }

    #[test]
    fn skips_collisions() {
        let mut seen = 0;
        let id = generate_unique_id(|candidate| {
            seen += 1;
            Ok(seen == 1 && candidate == candidate)
        })
        .unwrap();
        assert!(is_valid_id(&id));
        assert!(seen >= 2);
    }
}
