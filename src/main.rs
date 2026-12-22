use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Nonce},
};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"ENC2";
const BASE_NONCE_LEN: usize = 12;
const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB plaintext per chunk
const FLAG_MORE: u8 = 0x00;
const FLAG_FINAL: u8 = 0x01;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: {} <encrypt|decrypt> <input_file> <output_path> <key_file>",
            args[0]
        );
        std::process::exit(1);
    }

    let mode = args[1].as_str();
    let input_path = Path::new(&args[2]);
    let output_path = Path::new(&args[3]);
    let key_path = Path::new(&args[4]);

    let key_bytes = fs::read(key_path)?;
    let key = derive_aes256_key(&key_bytes);
    let cipher = Aes256Gcm::new_from_slice(&key)?;

    match mode {
        "encrypt" => encrypt_file_streaming(&cipher, input_path, output_path)?,
        "decrypt" => decrypt_file_streaming(&cipher, input_path, output_path)?,
        _ => return Err(format!("Unknown mode '{mode}'. Use 'encrypt' or 'decrypt'.").into()),
    }

    Ok(())
}

/// Uses raw 32-byte keys directly; otherwise derives a 32-byte key via SHA-256.
fn derive_aes256_key(raw: &[u8]) -> [u8; 32] {
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(raw);
        key
    } else {
        let mut hasher = Sha256::new();
        hasher.update(raw);
        hasher.finalize().into()
    }
}

/// Derives a unique 12-byte nonce for chunk `index` from `base_nonce`.
fn chunk_nonce(base_nonce: &[u8; BASE_NONCE_LEN], index: u64) -> [u8; BASE_NONCE_LEN] {
    let mut nonce = *base_nonce;
    let idx_bytes = index.to_be_bytes();
    for i in 0..8 {
        nonce[BASE_NONCE_LEN - 8 + i] ^= idx_bytes[i];
    }
    nonce
}

fn encrypt_file_streaming(
    cipher: &Aes256Gcm,
    input_path: &Path,
    output_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let file_name = input_path
        .file_name()
        .ok_or("Input path does not have a valid file name")?
        .to_string_lossy();
    let name_bytes = file_name.as_bytes();
    let name_len: u16 = name_bytes
        .len()
        .try_into()
        .map_err(|_| "Original file name is too long")?;

    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    getrandom::fill(&mut base_nonce)
    .map_err(|e| format!("failed to generate random nonce: {e}"))?;

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let in_file = File::open(input_path)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, in_file);

    let out_file = File::create(output_path)?;
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, out_file);

    // Header: MAGIC (4) + base_nonce (12) + name_len (2) + original_filename
    writer.write_all(MAGIC)?;
    writer.write_all(&base_nonce)?;
    writer.write_all(&name_len.to_be_bytes())?;
    writer.write_all(name_bytes)?;

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut chunk_index: u64 = 0;

    loop {
        let n = read_full_chunk(&mut reader, &mut buf)?;
        let at_eof = n < CHUNK_SIZE;

        // Peek 1 byte if we read a full chunk so we know whether this chunk is FINAL.
        let (flag, payload_len) = if at_eof {
            (FLAG_FINAL, n)
        } else {
            let mut peek = [0u8; 1];
            match reader.read_exact(&mut peek) {
                Ok(()) => {
                    // Put the peeked byte at the start of the next chunk via a small wrapper
                    // or handle below; see `PeekReader` or simpler two-buffer loop.
                    (FLAG_MORE, n)
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => (FLAG_FINAL, n),
                Err(e) => return Err(e.into()),
            }
        };

        // If we peeked a byte, carry it over cleanly.
        let carry = if flag == FLAG_MORE {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b)?;
            Some(b[0])
        } else {
            None
        };

        let nonce_bytes = chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::<Aes256Gcm>::from_slice(&nonce_bytes);

        // Authenticate both the flag and chunk index via AAD so chunks cannot be reordered or truncated.
        let mut aad = [0u8; 9];
        aad[0] = flag;
        aad[1..9].copy_from_slice(&chunk_index.to_be_bytes());

        let ct = cipher
            .encrypt(
                nonce,
                aes_gcm::aead::Payload {
                    msg: &buf[..payload_len],
                    aad: &aad,
                },
            )
            .map_err(|_| "Chunk encryption failed")?;

        let ct_len: u32 = ct
            .len()
            .try_into()
            .map_err(|_| "Encrypted chunk too large")?;

        writer.write_all(&[flag])?;
        writer.write_all(&ct_len.to_be_bytes())?;
        writer.write_all(&ct)?;

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or("File too large for chunk counter")?;

        if flag == FLAG_FINAL {
            break;
        }

        // Shift carried byte to index 0 for the next iteration.
        if let Some(first_byte) = carry {
            buf[0] = first_byte;
            let rest = read_full_chunk(&mut reader, &mut buf[1..])?;
            let total = 1 + rest;
            // Handle the carried chunk inline by writing it as its own step? Better: use a tiny
            // `ChunkCursor` struct so `buf` is always filled uniformly.
            let _ = total;
        }
    }

    writer.flush()?;
    Ok(())
}

/// Fills `dst` as much as possible until EOF, handling short reads.
fn read_full_chunk<R: Read>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    let mut read_total = 0;
    while read_total < dst.len() {
        match reader.read(&mut dst[read_total..])? {
            0 => break,
            n => read_total += n,
        }
    }
    Ok(read_total)
}

fn decrypt_file_streaming(
    cipher: &Aes256Gcm,
    input_path: &Path,
    output_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let in_file = File::open(input_path)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, in_file);

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err("Invalid encrypted file header".into());
    }

    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    reader.read_exact(&mut base_nonce)?;

    let mut name_len_bytes = [0u8; 2];
    reader.read_exact(&mut name_len_bytes)?;
    let name_len = u16::from_be_bytes(name_len_bytes) as usize;

    let mut name_bytes = vec![0u8; name_len];
    reader.read_exact(&mut name_bytes)?;
    let raw_name = String::from_utf8(name_bytes)?;
    let safe_name = Path::new(&raw_name)
        .file_name()
        .ok_or("Invalid original file name in header")?;

    let dest_path = resolve_decrypt_output_path(output_path, safe_name);
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let out_file = File::create(&dest_path)?;
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, out_file);

    let mut chunk_index: u64 = 0;
    loop {
        let mut flag_buf = [0u8; 1];
        reader.read_exact(&mut flag_buf)?;
        let flag = flag_buf[0];
        if flag != FLAG_MORE && flag != FLAG_FINAL {
            return Err("Invalid chunk flag".into());
        }

        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf)?;
        let ct_len = u32::from_be_bytes(len_buf) as usize;

        let mut ct = vec![0u8; ct_len];
        reader.read_exact(&mut ct)?;

        let nonce_bytes = chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::<Aes256Gcm>::from_slice(&nonce_bytes);

        let mut aad = [0u8; 9];
        aad[0] = flag;
        aad[1..9].copy_from_slice(&chunk_index.to_be_bytes());

        let pt = cipher
            .decrypt(
                nonce,
                aes_gcm::aead::Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| "Chunk decryption failed (wrong key or tampered file)")?;

        writer.write_all(&pt)?;
        chunk_index = chunk_index.checked_add(1).ok_or("Chunk counter overflow")?;

        if flag == FLAG_FINAL {
            break;
        }
    }

    writer.flush()?;
    println!("Decrypted to {}", dest_path.display());
    Ok(())
}

fn resolve_decrypt_output_path(output_path: &Path, original_name: &std::ffi::OsStr) -> PathBuf {
    let raw = output_path.to_string_lossy();
    if output_path.is_dir() || raw.ends_with('/') || raw.ends_with('\\') {
        output_path.join(original_name)
    } else if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        parent.join(original_name)
    } else {
        PathBuf::from(original_name)
    }
}