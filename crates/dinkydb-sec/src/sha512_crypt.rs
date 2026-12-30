//! Pure-Rust, `#![forbid(unsafe_code)]` Ulrich Drepper `SHA-512-CRYPT` (`$6$`) implementation.
//!
//! Uses `crate::hash::sha512_bytes` and `crate::ct::ct_eq` with zero extra cryptographic crates.
//! Supports optional `{SHA512-CRYPT}` scheme prefix and custom `rounds=<N>$` counts.

use crate::ct::ct_eq;
use crate::hash::sha512_bytes;

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ROUNDS_DEFAULT: u32 = 5_000;
const ROUNDS_MIN: u32 = 1_000;
const ROUNDS_MAX: u32 = 999_999_999;
const SALT_MAX_LEN: usize = 16;
const DIGEST_B64_LEN: usize = 86;

const PERMUTATION_TRIPLETS: [(usize, usize, usize); 21] = [
    (0, 21, 42),
    (22, 43, 1),
    (44, 2, 23),
    (3, 24, 45),
    (25, 46, 4),
    (47, 5, 26),
    (6, 27, 48),
    (28, 49, 7),
    (50, 8, 29),
    (9, 30, 51),
    (31, 52, 10),
    (53, 11, 32),
    (12, 33, 54),
    (34, 55, 13),
    (56, 14, 35),
    (15, 36, 57),
    (37, 58, 16),
    (59, 17, 38),
    (18, 39, 60),
    (40, 61, 19),
    (62, 20, 41),
];

/// Computes a `$6$[rounds=<N>$]<salt>$<86-char-digest>` SHA-512-CRYPT string.
pub fn compute_sha512_crypt(password: &[u8], salt: &[u8], rounds: Option<u32>) -> String {
    let salt = &salt[..salt.len().min(SALT_MAX_LEN)];
    let effective_rounds = rounds
        .map(|n| n.clamp(ROUNDS_MIN, ROUNDS_MAX))
        .unwrap_or(ROUNDS_DEFAULT);
    let key_len = password.len();
    let salt_len = salt.len();

    // 1. Digest B = SHA-512(password || salt || password)
    let mut b_in = Vec::with_capacity(key_len * 2 + salt_len);
    b_in.extend_from_slice(password);
    b_in.extend_from_slice(salt);
    b_in.extend_from_slice(password);
    let b = sha512_bytes(&b_in);

    // 2. Digest A = SHA-512(password || salt || repeat(B, key_len) || bit-pattern(key_len))
    let mut a_in = Vec::with_capacity(key_len * 2 + salt_len + 64 * 8);
    a_in.extend_from_slice(password);
    a_in.extend_from_slice(salt);
    extend_repeated(&mut a_in, &b, key_len);
    let mut bits = key_len;
    while bits > 0 {
        if bits & 1 != 0 {
            a_in.extend_from_slice(&b);
        } else {
            a_in.extend_from_slice(password);
        }
        bits >>= 1;
    }
    let a = sha512_bytes(&a_in);

    // 3. DP = SHA-512(password repeated key_len times); P = repeat_trunc(DP, key_len)
    let mut dp_in = Vec::with_capacity(key_len * key_len.min(128));
    for _ in 0..key_len {
        dp_in.extend_from_slice(password);
    }
    let dp = sha512_bytes(&dp_in);
    let mut p = Vec::with_capacity(key_len);
    extend_repeated(&mut p, &dp, key_len);

    // 4. DS = SHA-512(salt repeated (16 + A[0]) times); S = repeat_trunc(DS, salt_len)
    let ds_reps = 16 + usize::from(a[0]);
    let mut ds_in = Vec::with_capacity(salt_len * ds_reps);
    for _ in 0..ds_reps {
        ds_in.extend_from_slice(salt);
    }
    let ds = sha512_bytes(&ds_in);
    let mut s = Vec::with_capacity(salt_len);
    extend_repeated(&mut s, &ds, salt_len);

    // 5. Mixing loop over `effective_rounds` iterations (reuses a single scratch buffer)
    let mut c = a;
    let mut round_buf = Vec::with_capacity(64 + 2 * key_len + salt_len);
    for i in 0..effective_rounds {
        round_buf.clear();
        if i % 2 == 1 {
            round_buf.extend_from_slice(&p);
        } else {
            round_buf.extend_from_slice(&c);
        }
        if i % 3 != 0 {
            round_buf.extend_from_slice(&s);
        }
        if i % 7 != 0 {
            round_buf.extend_from_slice(&p);
        }
        if i % 2 == 1 {
            round_buf.extend_from_slice(&c);
        } else {
            round_buf.extend_from_slice(&p);
        }
        c = sha512_bytes(&round_buf);
    }

    // 6. Encode 64-byte digest into 86-character crypt-base64 string
    let mut digest = String::with_capacity(DIGEST_B64_LEN);
    for &(i2, i1, i0) in &PERMUTATION_TRIPLETS {
        b64_from_24bit(c[i2], c[i1], c[i0], 4, &mut digest);
    }
    b64_from_24bit(0, 0, c[63], 2, &mut digest);

    let salt_str = String::from_utf8_lossy(salt);
    if rounds.is_some() {
        format!("$6$rounds={effective_rounds}${salt_str}${digest}")
    } else {
        format!("$6${salt_str}${digest}")
    }
}

/// Verifies `password` in constant time against a `{SHA512-CRYPT}$6$...` or bare `$6$...` hash.
pub fn verify_sha512_crypt(password: &str, stored: &str) -> bool {
    let raw = stored.strip_prefix("{SHA512-CRYPT}").unwrap_or(stored);
    let Some(rest) = raw.strip_prefix("$6$") else {
        return false;
    };

    let (rounds, after_rounds) = if let Some(r_rest) = rest.strip_prefix("rounds=") {
        let Some((r_str, tail)) = r_rest.split_once('$') else {
            return false;
        };
        let Ok(parsed_r) = r_str.parse::<u32>() else {
            return false;
        };
        if !(ROUNDS_MIN..=ROUNDS_MAX).contains(&parsed_r) {
            return false;
        }
        (Some(parsed_r), tail)
    } else {
        (None, rest)
    };

    let Some((salt, expected_digest)) = after_rounds.split_once('$') else {
        return false;
    };
    if salt.is_empty()
        || salt.len() > SALT_MAX_LEN
        || expected_digest.len() != DIGEST_B64_LEN
        || expected_digest.contains('$')
    {
        return false;
    }

    let computed = compute_sha512_crypt(password.as_bytes(), salt.as_bytes(), rounds);
    ct_eq(computed.as_bytes(), raw.as_bytes())
}

fn extend_repeated(out: &mut Vec<u8>, src: &[u8], mut remaining: usize) {
    while remaining >= src.len() {
        out.extend_from_slice(src);
        remaining -= src.len();
    }
    if remaining > 0 {
        out.extend_from_slice(&src[..remaining]);
    }
}

fn b64_from_24bit(b2: u8, b1: u8, b0: u8, n: usize, out: &mut String) {
    let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    for _ in 0..n {
        out.push(ITOA64[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_drepper_sha512_crypt_vectors() {
        let cases: &[(&str, &str)] = &[
            (
                "Hello world!",
                "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            ),
            (
                "Hello world!",
                "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
            ),
            (
                "",
                "$6$saltstring$kyGrqt6gmjAdtFLPrflEFifSYLCWWq1pyx95SvqinLDy2UHmj0sTF0MSLMwxPFZc3tu5kQckI8fks0zOPda3n1",
            ),
        ];
        for &(pw, expected) in cases {
            assert!(verify_sha512_crypt(pw, expected));
            assert!(verify_sha512_crypt(
                pw,
                &format!("{{SHA512-CRYPT}}{expected}")
            ));
            assert!(!verify_sha512_crypt("wrong", expected));
        }
    }
}
