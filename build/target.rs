//! Supported target classification and Arm Cortex-M Helium MVE flag detection.

use crate::asm::ObjFmt;
use std::env;

pub(crate) struct TargetInfo {
    pub(crate) arch: String,
    pub(crate) fmt: ObjFmt,
    pub(crate) is_x86_64: bool,
    pub(crate) cortex_m_mve: bool,
}

/// Detect whether the caller compiled this Arm Cortex-M build for an Armv8.1-M
/// Helium MVE target (`-C target-cpu=cortex-m55|cortex-m85|cortex-m52`,
/// `-C target-feature=+mve|+mve.fp`, or future `CARGO_CFG_TARGET_FEATURE`).
///
/// Matches rustc precedence: resolve the final `target-cpu` baseline first,
/// then apply all `target-feature` overrides left-to-right so `-C
/// target-feature=-mve -C target-cpu=cortex-m55` stays disabled. Recognizes
/// both `-C`/`-C...` and `--codegen`/`--codegen=...`.
pub(crate) fn cortex_m_mve_enabled() -> bool {
    let encoded = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let mut tokens = encoded.split('\x1f').filter(|s| !s.is_empty());
    let mut target_cpu: Option<&str> = None;
    let mut mve_override: Option<bool> = None;
    while let Some(tok) = tokens.next() {
        let opt = if tok == "-C" || tok == "--codegen" { tokens.next() } else { tok.strip_prefix("-C").or_else(|| tok.strip_prefix("--codegen=")) };
        if let Some(kv) = opt {
            if let Some(cpu) = kv.strip_prefix("target-cpu=").or_else(|| kv.strip_prefix("target_cpu=")) {
                target_cpu = Some(cpu);
            } else if let Some(feats) = kv.strip_prefix("target-feature=").or_else(|| kv.strip_prefix("target_feature=")) {
                for f in feats.split(',') {
                    match f {
                        "+mve" | "+mve.fp" => mve_override = Some(true),
                        "-mve" => mve_override = Some(false),
                        // `-mve.fp` disables FP MVE only; our kernel uses integer MVE instructions.
                        "-mve.fp" => {}
                        _ => {}
                    }
                }
            }
        }
    }
    mve_override.unwrap_or_else(|| {
        env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default().split(',').any(|f| matches!(f, "mve" | "mve.fp"))
            || matches!(target_cpu, Some("cortex-m55" | "cortex-m85" | "cortex-m52"))
    })
}

/// Validate the compilation target against the explicit Tier 1 / Tier 2 matrix,
/// failing early with a clear diagnostic for any unlisted target (#160, #180).
pub(crate) fn validate_target() -> TargetInfo {
    let var = |name: &str| env::var(name).unwrap_or_default();
    let target = var("TARGET");
    let arch = var("CARGO_CFG_TARGET_ARCH");
    let os = var("CARGO_CFG_TARGET_OS");
    let target_env = var("CARGO_CFG_TARGET_ENV");
    let target_abi = var("CARGO_CFG_TARGET_ABI");
    let ptr_width = var("CARGO_CFG_TARGET_POINTER_WIDTH");
    let little = var("CARGO_CFG_TARGET_ENDIAN") == "little";

    let linux_env = matches!(target_env.as_str(), "gnu" | "musl") && target_abi.is_empty();
    let win_env = matches!(target_env.as_str(), "msvc" | "gnu") && target_abi.is_empty();
    let bare_metal = os == "none" && target_env.is_empty() && target_abi.is_empty();

    let supported = little
        && !target.starts_with("arm64e-")
        && match (arch.as_str(), os.as_str(), ptr_width.as_str()) {
            ("x86_64", "linux", "64") => linux_env,
            ("x86_64", "macos", "64") => target_abi.is_empty(),
            ("x86_64", "windows", "64") => win_env,
            ("x86_64", "none", "64") => bare_metal,
            ("aarch64", "linux", "64") => linux_env,
            ("aarch64", "macos", "64") => target_abi.is_empty(),
            ("aarch64", "windows", "64") => win_env,
            ("aarch64", "none", "64") => bare_metal,
            // Tier 2 (Proved & Emulated-Tested, Best-Effort Speed, #598):
            ("riscv64", "linux", "64") => linux_env,
            ("riscv64", "none", "64") => bare_metal,
            // Tier 2 Arm Cortex-M (#616): Armv8-M Mainline & Armv8.1-M only.
            ("arm", "none", "32") => target_env.is_empty() && matches!(target.as_str(), "thumbv8m.main-none-eabi" | "thumbv8m.main-none-eabihf"),
            _ => false,
        };

    assert!(
        supported,
        "blake3-servil-core runs on 64-bit little-endian x86-64 (Linux GNU/musl, macOS, Windows MSVC/GNU, and bare-metal), AArch64 (Linux GNU/musl, macOS, Windows MSVC/GNU [Tier 2], and bare-metal), RISC-V (Tier 2: Linux GNU/musl and bare-metal), and Arm Cortex-M (Tier 2: thumbv8m.main-none-eabi/eabihf); for {target}, use official BLAKE3 (https://github.com/BLAKE3-team/BLAKE3)",
    );

    let fmt = match os.as_str() {
        "macos" => ObjFmt::MachO,
        "windows" => ObjFmt::Coff,
        _ => ObjFmt::Elf,
    };
    let is_x86_64 = arch == "x86_64";
    let cortex_m_mve = arch == "arm" && cortex_m_mve_enabled();
    TargetInfo { arch, fmt, is_x86_64, cortex_m_mve }
}
