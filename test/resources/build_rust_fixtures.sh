#!/bin/bash
set -euo pipefail
# Build the Rust fixtures used by TestScanRealRustBinary. Needs a Rust
# toolchain plus cargo-auditable and crates.io access, so the fixtures are
# committed and the test skips when they are absent (check-payload CI has no
# Rust toolchain). Run this to regenerate them.
#
# Install: rustup, then `cargo install cargo-auditable`, plus the OpenSSL
# development headers and pkg-config for the openssl crate, python3 for PyO3,
# and a C compiler. Produces x86_64 ELF;
# the committed fixtures are arch-specific, so regenerate on the same arch.
#
# Fixture matrix (expected scanner verdict, with no Rust module attested):
#   ring-bin       ring runtime dep, cargo-auditable   (FAIL: provider not attested)
#   rustcrypto     pure-Rust sha2, no bundled backend  (FAIL: provider not attested)
#   clean          no crypto, cargo-auditable          (WARN: no provider, indeterminate)
#   clean-noaudit  no crypto, built without auditable  (WARN: no manifest)
#   ring-stripped  ring binary, .dep-v0 removed + strip (WARN: no provider detected)
#   ring-corrupt   ring binary, .dep-v0 overwritten     (FAIL: unparseable manifest)
#   rustcrypto-noaudit    sha2, built without auditable         (FAIL: sha2 named by Rust symbols)
#   openssl-sha2-noaudit  system openssl + sha2, no auditable   (FAIL: sha2 named by Rust symbols)
#   openssl-noaudit       system openssl only, no auditable     (PASS: symbols show no denied crate)
#   openssl-stripped      openssl-noaudit with .symtab stripped (WARN: nothing to inspect)
#   rustcrypto-traits-noaudit  hmac + aes-gcm + sha2, no auditable (FAIL: aes, hmac, sha2 named by v0 symbols)
#   legacy-rustcrypto-noaudit  the same, legacy symbol mangling   (FAIL: aes, hmac, sha2 named by legacy symbols)
#   chacha20poly1305-noaudit  chacha20poly1305, no auditable    (FAIL: named by v0 type arguments)
#   sha3-noaudit          sha3, no auditable                  (FAIL: keccak named by v0 symbols)
#   openssl-sha2-exports-stripped  openssl-sha2 linked -rdynamic, stripped (FAIL: sha2 named by exports)
#   pyo3_sha2.abi3.so     PyO3 module using sha2, mode 0644     (FAIL: sha2 named by Rust symbols)
#   pyo3_clean.abi3.so    PyO3 module, no crypto, mode 0644     (PASS: symbols show no denied crate)
#   pyo3_stripped.abi3.so pyo3_clean with .symtab stripped      (WARN: nothing to inspect)
#   rust_cdylib.so        Rust cdylib using sha2, no PyInit_    (SKIP: not a Python extension)
#   c_ext.so              C library exporting PyInit_c_ext      (SKIP: not built by rustc)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$SCRIPT_DIR/rust"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
cd "$WORK"

mkcrate() { # name  dep-line  body
  cargo new --bin "$1" -q
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s\n' "$1" "$2" > "$1/Cargo.toml"
  printf '%s\n' "$3" > "$1/src/main.rs"
}

mkcrate ring-bin 'ring = "0.17"' 'fn main(){ let d = ring::digest::digest(&ring::digest::SHA256, b"x"); println!("{}", d.as_ref().len()); }'
mkcrate rustcrypto 'sha2 = "0.10"' 'use sha2::{Sha256,Digest}; fn main(){ let mut h=Sha256::new(); h.update(b"x"); println!("{:x}", h.finalize()); }'
mkcrate clean 'serde = "1"' 'fn main(){ println!("clean"); }'
mkcrate openssl-bin 'openssl = "0.10"' 'fn main(){ println!("{}", openssl::sha::sha256(b"x").len()); }'
mkcrate rustcrypto-traits 'aes-gcm = "0.10"
hmac = "0.12"
sha2 = "0.10"' 'use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce}; use hmac::{Hmac, Mac}; use sha2::Sha256;
fn main(){ let mut m = <Hmac<Sha256> as Mac>::new_from_slice(b"k").unwrap(); m.update(b"x"); let t = m.finalize().into_bytes();
let c = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap(); let ct = c.encrypt(Nonce::from_slice(&[0u8; 12]), b"x".as_ref()).unwrap(); println!("{} {}", t.len(), ct.len()); }'
mkcrate chacha20poly1305-bin 'chacha20poly1305 = "0.10"' 'use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
fn main(){ let c = ChaCha20Poly1305::new_from_slice(&[0u8; 32]).unwrap(); let ct = c.encrypt(Nonce::from_slice(&[0u8; 12]), b"x".as_ref()).unwrap(); println!("{}", ct.len()); }'
mkcrate sha3-bin 'sha3 = "0.10"' 'use sha3::{Digest, Sha3_256}; fn main(){ println!("{:x}", Sha3_256::digest(b"x")); }'
mkcrate openssl-sha2 'openssl = "0.10"
sha2 = "0.10"' 'use sha2::{Sha256,Digest}; fn main(){ println!("{} {:x}", openssl::sha::sha256(b"x").len(), Sha256::digest(b"x")); }'

mkpyo3() { # name  extra-dep-line  body
  cargo new --lib "$1" -q
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[dependencies]\npyo3 = { version = "0.25", features = ["extension-module", "abi3-py38"] }\n%s\n' "$1" "$2" > "$1/Cargo.toml"
  printf '%s\n' "$3" > "$1/src/lib.rs"
}

mkpyo3 pyo3_sha2 'sha2 = "0.10"' 'use pyo3::prelude::*; use sha2::Digest;
#[pyfunction] fn digest(data: &[u8]) -> Vec<u8> { sha2::Sha256::digest(data).to_vec() }
#[pymodule] fn pyo3_sha2(m: &Bound<'"'"'_, PyModule>) -> PyResult<()> { m.add_function(wrap_pyfunction!(digest, m)?) }'
mkpyo3 pyo3_clean '' 'use pyo3::prelude::*;
#[pyfunction] fn hello() -> &'"'"'static str { "hello" }
#[pymodule] fn pyo3_clean(m: &Bound<'"'"'_, PyModule>) -> PyResult<()> { m.add_function(wrap_pyfunction!(hello, m)?) }'

cargo new --lib rust_cdylib -q
printf '[package]\nname = "rust_cdylib"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[dependencies]\nsha2 = "0.10"\n' > rust_cdylib/Cargo.toml
printf '%s\n' 'use sha2::Digest; #[no_mangle] pub extern "C" fn digest_len(p: *const u8, n: usize) -> usize { sha2::Sha256::digest(unsafe { std::slice::from_raw_parts(p, n) }).len() }' > rust_cdylib/src/lib.rs

build() { ( cd "$WORK/$1" && cargo auditable build --release -q && cp target/release/"$1" "$OUT/$1" ) ; }
build ring-bin
build rustcrypto
build clean

# clean built without cargo-auditable: no .dep-v0 section
( cd clean && cargo build --release -q && cp target/release/clean "$OUT/clean-noaudit" )

# built without cargo-auditable: no .dep-v0, so only Rust symbols show the crates
noaudit() { ( cd "$WORK/$1" && cargo build --release -q && cp target/release/"$1" "$OUT/$2" ) ; }
noaudit rustcrypto rustcrypto-noaudit
noaudit openssl-sha2 openssl-sha2-noaudit
noaudit openssl-bin openssl-noaudit
noaudit rustcrypto-traits rustcrypto-traits-noaudit
noaudit chacha20poly1305-bin chacha20poly1305-noaudit
noaudit sha3-bin sha3-noaudit
( cd rustcrypto-traits && RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Z unstable-options -C symbol-mangling-version=legacy" cargo build --release -q && cp target/release/rustcrypto-traits "$OUT/legacy-rustcrypto-noaudit" )

# stripped, but -rdynamic leaves Rust symbols in .dynsym
( cd openssl-sha2 && RUSTFLAGS="-C link-args=-rdynamic" cargo build --release -q && cp target/release/openssl-sha2 "$OUT/openssl-sha2-exports-stripped" )
strip "$OUT/openssl-sha2-exports-stripped"

# Python extension modules, installed without the x bit the way a wheel may be
pylib() { ( cd "$WORK/$1" && cargo build --release -q && install -m 0644 target/release/lib"$1".so "$OUT/$2" ) ; }
pylib pyo3_sha2 pyo3_sha2.abi3.so
pylib pyo3_clean pyo3_clean.abi3.so
pylib rust_cdylib rust_cdylib.so
install -m 0644 "$OUT/pyo3_clean.abi3.so" "$OUT/pyo3_stripped.abi3.so"
strip "$OUT/pyo3_stripped.abi3.so"
printf 'void *PyInit_c_ext(void) { return 0; }\n' > c_ext.c
cc -shared -fPIC -o "$OUT/c_ext.so" c_ext.c
chmod 0644 "$OUT/c_ext.so"

# links system openssl, with no manifest and no symbol table left to inspect
cp "$OUT/openssl-noaudit" "$OUT/openssl-stripped"
strip "$OUT/openssl-stripped"

# evasion case: real bundled crypto, symbols stripped and manifest removed
cp "$OUT/ring-bin" "$OUT/ring-stripped"
objcopy --remove-section .dep-v0 "$OUT/ring-stripped"
strip "$OUT/ring-stripped"

# corrupt manifest: .dep-v0 replaced with non-zlib bytes
head -c 64 /dev/urandom > "$WORK/garbage.bin"
cp "$OUT/ring-bin" "$OUT/ring-corrupt"
objcopy --update-section .dep-v0="$WORK/garbage.bin" "$OUT/ring-corrupt"

echo "Built fixtures in $OUT:"
ls -la "$OUT"
