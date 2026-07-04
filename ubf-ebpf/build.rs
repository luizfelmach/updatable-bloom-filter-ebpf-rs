use std::env;
use which::which;

/// Building this crate has an undeclared dependency on the `bpf-linker` binary. This would be
/// better expressed by [artifact-dependencies][bindeps] but issues such as
/// https://github.com/rust-lang/cargo/issues/12385 make their use impractical for the time being.
///
/// This file implements an imperfect solution: it causes cargo to rebuild the crate whenever the
/// mtime of `which bpf-linker` changes. Note that possibility that a new bpf-linker is added to
/// $PATH ahead of the one used as the cache key still exists. Solving this in the general case
/// would require rebuild-if-changed-env=PATH *and* rebuild-if-changed={every-directory-in-PATH}
/// which would likely mean far too much cache invalidation.
///
/// [bindeps]: https://doc.rust-lang.org/nightly/cargo/reference/unstable.html?highlight=feature#artifact-dependencies
fn main() {
    let bpf_linker = which("bpf-linker").unwrap();
    println!("cargo:rerun-if-changed={}", bpf_linker.to_str().unwrap());

    // Re-run this build script when these env vars change so that config.rs is regenerated.
    println!("cargo:rerun-if-env-changed=UBF_SIZE");
    println!("cargo:rerun-if-env-changed=EPOCH_TIME_MS");

    let max_entries = env::var("UBF_SIZE")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1024);

    let epoch_time_ms = env::var("EPOCH_TIME_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(150);

    let out_dir = env::var("OUT_DIR").unwrap();
    let dest_path = format!("{out_dir}/config.rs");
    std::fs::write(
        &dest_path,
        format!(
            "pub const MAX_ENTRIES: u32 = {max_entries};\npub const EPOCH_TIME_MS: u64 = {epoch_time_ms};\n"
        ),
    )
    .unwrap_or_else(|e| panic!("failed to write {dest_path}: {e}"));
}
