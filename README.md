# `file_crypt`

A Rust CLI tool for streaming authenticated file encryption and decryption using **AES-256-GCM**, with original filename preservation and chunk-level integrity checks.

## Features

* **Streaming chunked I/O:** Encrypts and decrypts large files in 1 MiB chunks using `BufReader` and `BufWriter` to keep memory usage bounded.
* **Authenticated encryption:** Uses AES-256-GCM with per-chunk nonces derived from a random 12-byte base nonce and a monotonic chunk index.
* **Truncation & reordering protection:** Authenticates each chunk's flag (`MORE` / `FINAL`) and index via GCM AAD (`[flag: u8][chunk_index: u64 BE]`).
* **Original filename recovery:** Embeds the original filename in the container header and sanitizes it with `Path::file_name()` on decryption to prevent path traversal.

## Project Setup

```bash
cargo new file_crypt
cd file_crypt
cargo add aes-gcm@0.11 sha2@0.10 getrandom@0.3

```

Place the streaming implementation in `src/main.rs` (including the `.map_err(...)` conversion on `getrandom::fill(&mut base_nonce)` so it converts cleanly into `Box<dyn std::error::Error>`).

## Usage

```bash
# Generate a 32-byte key file
head -c 32 /dev/urandom > secret.key

# Encrypt
cargo run -- encrypt ./docs/report.pdf ./out/report.bin secret.key

# Decrypt (restores ./out/report.pdf using the embedded filename)
cargo run -- decrypt ./out/report.bin ./out/ secret.key

```

### Arguments

```text
file_crypt <encrypt|decrypt> <input_file> <output_path> <key_file>

```

* `encrypt|decrypt`: Operation mode.
* `input_file`: Path to the source file.
* `output_path`: Destination file path when encrypting; target directory (or path whose parent directory is used) when decrypting.
* `key_file`: Path to the key file.

## Container Format (`ENC2`)

| Section | Size | Description |
| --- | --- | --- |
| Magic | 4 bytes | `ENC2` |
| Base nonce | 12 bytes | Random nonce generated per file |
| Filename length | 2 bytes | Big-endian `u16` byte length |
| Original filename | Variable | UTF-8 filename bytes |
| Chunks | Repeated | `[flag: u8][ct_len: u32 BE][ciphertext + GCM tag]` |

## Security Notes & Limitations

* **Key handling:** Raw 32-byte keys are used directly; other lengths are hashed with SHA-256. For human passwords, use a memory-hard KDF (such as Argon2id) with a stored salt.
* **Partial output on failure:** Streaming decryption writes chunks as they are verified. If a later chunk fails authentication, earlier chunks may already exist on disk unless you write to a temporary file and rename on success.
* **Custom format:** For high-stakes production workloads, prefer battle-tested tools and formats (such as `age`) over custom framing.
