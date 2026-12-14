//! Assembly preprocessing, label namespacing, Mach-O `.alt_entry` atom
//! gluing, and Win64 COFF SEH unwind emission for `blake3-servil-core`.

use std::collections::{HashMap, HashSet};

fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$'
}

/// Append `line` to `out`, rewriting maximal label-byte identifiers present in
/// `rewrites` in a single pass while preserving arbitrary UTF-8 outside them.
fn push_rewritten_line(out: &mut String, line: &str, rewrites: &HashMap<String, String>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        if is_label_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_label_byte(bytes[i]) {
                i += 1;
            }
            if let Some(to) = rewrites.get(&line[start..i]) {
                out.push_str(&line[last..start]);
                out.push_str(to);
                last = i;
            }
        } else {
            i += 1;
        }
    }
    out.push_str(&line[last..]);
}

/// Parse a private label definition at the start of a trimmed line, if any.
fn defined_label(trimmed: &str) -> Option<&str> {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with('#') {
        return None;
    }
    let colon = trimmed.find(':')?;
    let name = trimmed[..colon].trim_end();
    if name.is_empty() || name.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    if name.bytes().all(is_label_byte) { Some(name) } else { None }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjFmt {
    MachO,
    Coff,
    Elf,
}

/// Parse a callee-saved register push instruction (`push rbp|rbx|r12..r15|rdi|rsi`).
fn parse_x86_push_reg(trimmed: &str) -> Option<&str> {
    let code = trimmed.split([';', '#']).next()?.split("//").next()?.trim();
    let rest = code.strip_prefix("push")?.trim_start();
    if rest.len() == code.len() - 4 {
        return None;
    }
    let reg = rest.split_whitespace().next()?;
    if matches!(reg, "rbp" | "rbx" | "r12" | "r13" | "r14" | "r15" | "rdi" | "rsi") && rest == reg { Some(reg) } else { None }
}

/// True iff `trimmed` is the canonical frame-pointer setup `mov rbp, rsp`.
fn is_x86_mov_rbp_rsp(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("mov") else {
        return false;
    };
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let mut parts = rest.split(',');
    let Some(dst) = parts.next() else { return false };
    let Some(src) = parts.next() else { return false };
    parts.next().is_none() && dst.trim() == "rbp" && src.trim() == "rsp"
}

/// Wrap every stack-adjusting x86-64 kernel frame in Microsoft x64 COFF SEH
/// unwind directives (`.seh_proc`, `.seh_pushreg`, `.seh_setframe`,
/// `.seh_endprologue`, `.seh_endproc`) so Windows `.pdata`/`.xdata` covers all
/// non-leaf routines cleanly (#668). Pure leaf code (before a frame's first
/// `push`, after a frame's `ret` on `_done:` early exits, and push-free
/// kernels) needs no `.pdata` entry under the Microsoft x64 ABI.
fn emit_win64_seh(asm: &str, globals: &HashSet<&str>, tag: &str) -> String {
    let mut out = String::with_capacity(asm.len() + 2048);
    let mut in_seh_proc = false;
    let mut in_prologue = false;
    let mut seh_idx = 0usize;
    let mut prev_was_ret = false;

    for line in asm.lines() {
        let trimmed = line.trim();
        let closes_proc = in_seh_proc
            && (trimmed.starts_with(".section ")
                || trimmed == ".text"
                || defined_label(trimmed).is_some_and(|lbl| globals.contains(lbl) || (prev_was_ret && trimmed == format!("{lbl}:") && lbl.ends_with("_done"))));
        if closes_proc {
            if in_prologue {
                out.push_str(".seh_endprologue\n");
                in_prologue = false;
            }
            out.push_str(".seh_endproc\n");
            in_seh_proc = false;
        }

        if in_prologue {
            if let Some(reg) = parse_x86_push_reg(trimmed) {
                out.push_str(line);
                out.push('\n');
                out.push_str(".seh_pushreg ");
                out.push_str(reg);
                out.push('\n');
                prev_was_ret = false;
                continue;
            }
            if is_x86_mov_rbp_rsp(trimmed) {
                out.push_str(line);
                out.push('\n');
                out.push_str(".seh_setframe rbp, 0\n");
                out.push_str(".seh_endprologue\n");
                in_prologue = false;
                prev_was_ret = false;
                continue;
            }
            out.push_str(".seh_endprologue\n");
            in_prologue = false;
        }

        if !in_seh_proc && let Some(reg) = parse_x86_push_reg(trimmed) {
            let lbl = format!(".L_b3s_seh_{tag}_{seh_idx}");
            seh_idx += 1;
            out.push_str(&lbl);
            out.push_str(":\n.seh_proc ");
            out.push_str(&lbl);
            out.push('\n');
            out.push_str(line);
            out.push('\n');
            out.push_str(".seh_pushreg ");
            out.push_str(reg);
            out.push('\n');
            in_seh_proc = true;
            in_prologue = true;
            prev_was_ret = false;
            continue;
        }

        out.push_str(line);
        out.push('\n');
        if !trimmed.is_empty() && !trimmed.starts_with("//") && !trimmed.starts_with('.') {
            prev_was_ret = trimmed == "ret";
        }
    }

    if in_seh_proc {
        if in_prologue {
            out.push_str(".seh_endprologue\n");
        }
        out.push_str(".seh_endproc\n");
    }
    out
}

/// Validate and strip only the exact approved C-preprocessor lines in `c/*.S`,
/// namespace every private label per file (Mach-O `L...` on macOS, ELF/COFF
/// `.L...` on Linux/Windows) so fat-LTO and Mach-O relocations never collide,
/// rewrite ELF section/metadata directives for COFF on Windows (emitting Win64
/// `.seh_*` unwind metadata on x86-64, #668), emit `endbr64` for `_CET_ENDBR`
/// entry pads, and `.purgem` every `.macro` at file end (#487).
pub(crate) fn preprocess_asm(src_rel: &str, src: &str, fmt: ObjFmt, is_x86_64: bool, tag: &str) -> String {
    #[derive(Clone, Copy)]
    enum Cond {
        Keep,
        Drop,
    }

    let mut globals: HashSet<&str> = HashSet::new();
    let mut macros: Vec<&str> = Vec::new();
    let mut filtered: Vec<String> = Vec::with_capacity(src.lines().count() + 16);
    let mut stack: Vec<Cond> = Vec::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with('#') {
            match trimmed {
                "#if defined(__ELF__) && defined(__linux__)"
                | "#if defined(__ELF__) && defined(__CET__) && defined(__has_include)"
                | "#if __has_include(<cet.h>)"
                | "#if !defined(_CET_ENDBR)" => {
                    stack.push(Cond::Drop);
                }
                "#ifdef __APPLE__" => {
                    stack.push(if fmt == ObjFmt::MachO { Cond::Keep } else { Cond::Drop });
                }
                "#else" => {
                    let top = stack.last_mut().unwrap_or_else(|| panic!("{src_rel}:{lineno}: #else without matching #if"));
                    *top = match *top {
                        Cond::Keep => Cond::Drop,
                        Cond::Drop => Cond::Keep,
                    };
                }
                "#endif" => {
                    stack.pop().unwrap_or_else(|| panic!("{src_rel}:{lineno}: #endif without matching #if"));
                }
                "#include <cet.h>" | "#define _CET_ENDBR" => {}
                other => panic!("{src_rel}:{lineno}: unapproved preprocessor directive in assembly source: {other}"),
            }
            continue;
        }

        if stack.iter().any(|c| matches!(c, Cond::Drop)) {
            continue;
        }
        if trimmed == ".intel_syntax noprefix" || trimmed.starts_with(".section .note.GNU-stack") {
            continue;
        }
        if fmt == ObjFmt::Coff
            && (trimmed.starts_with(".type ") || trimmed.starts_with(".size ") || trimmed.starts_with(".hidden ") || trimmed.starts_with(".cfi_"))
        {
            continue;
        }
        if fmt == ObjFmt::MachO && is_x86_64 {
            // BLAKE3-Servil's own x86-64 kernels are written for ELF only.
            if trimmed.starts_with(".type ") || trimmed.starts_with(".size ") {
                continue;
            }
            if let Some(sym) = trimmed.strip_prefix(".hidden ") {
                filtered.push(format!(".private_extern {sym}"));
                continue;
            }
        }
        if trimmed == "_CET_ENDBR" {
            filtered.push("        endbr64".to_owned());
            continue;
        }
        match (fmt, trimmed) {
            (ObjFmt::Coff, ".section .rodata") => {
                filtered.push(".section .rdata,\"dr\"".to_owned());
                continue;
            }
            (ObjFmt::Coff, ".section .text") => {
                filtered.push(".text".to_owned());
                continue;
            }
            (ObjFmt::MachO, ".section .rodata") if is_x86_64 => {
                filtered.push(".section __TEXT,__const".to_owned());
                continue;
            }
            (ObjFmt::MachO, ".section .text") if is_x86_64 => {
                filtered.push(".text".to_owned());
                continue;
            }
            (ObjFmt::Elf, ".text" | ".section .text") => {
                filtered.push(".section .text.blake3_servil_asm,\"ax\",%progbits".to_owned());
                continue;
            }
            _ => {}
        }

        if let Some(rest) = trimmed.strip_prefix(".global ").or_else(|| trimmed.strip_prefix(".globl ")) {
            if let Some(sym) = rest.split_whitespace().next() {
                globals.insert(sym);
            }
        }
        if let Some(rest) = trimmed.strip_prefix(".macro ") {
            if let Some(name) = rest.split(|c: char| c.is_whitespace() || c == ',').next()
                && !name.is_empty()
            {
                macros.push(name);
            }
        }
        filtered.push(raw_line.to_owned());
    }

    assert!(stack.is_empty(), "{src_rel}: unterminated #if block in assembly source");

    // Every kernel file exports paired Mach-O (`_sym`) and ELF (`sym`) labels.
    // Under `core::arch::global_asm!` on macOS, LLVM emits `.subsections_via_symbols`,
    // which makes `ld64` split atoms at every non-`L` symbol: a paired `_sym:` /
    // `sym:` leaves `_sym` as a 0-byte atom that `-Wl,-order_file` or `-dead_strip`
    // separates from the code! Drop the wrong-ABI alias on both platforms, and on
    // Mach-O mark every global label after the first in each file `.alt_entry`
    // (with a trailing `brk #0` sentinel so trailing `*_end` labels stay strictly
    // inside the atom) so fallthrough entries (`k1` -> `c1`, `sme2` -> `.Lchunks_body`)
    // and `*_end` prefetch bounds stay glued inside one atom, matching standalone `cc` (#487).
    let mut drop_globals: HashSet<&str> = HashSet::new();
    for &sym in &globals {
        if fmt == ObjFmt::MachO {
            if !sym.starts_with('_') && globals.contains(format!("_{sym}").as_str()) {
                drop_globals.insert(sym);
            }
        } else if let Some(bare) = sym.strip_prefix('_')
            && globals.contains(bare)
        {
            drop_globals.insert(sym);
        }
    }

    // Collect every non-exported label defined in this file so Mach-O local
    // branch targets (`L...`) and ELF/COFF fat-LTO private symbols (`.L...`) are
    // both unique across the crate and any downstream consumer.
    let local_prefix = if fmt == ObjFmt::MachO { "L_b3s_" } else { ".L_b3s_" };
    let mut rewrites: HashMap<String, String> = HashMap::new();
    for line in &filtered {
        if let Some(lbl) = defined_label(line.trim())
            && !globals.contains(lbl)
            && !rewrites.contains_key(lbl)
        {
            let clean = lbl.trim_start_matches('.').replace(['.', '$'], "_");
            rewrites.insert(lbl.to_owned(), format!("{local_prefix}{tag}_{clean}"));
        }
    }

    // Mach-O C symbols carry a leading `_`. The x86-64 kernels with no
    // `_sym` twin for a bare `sym` get their Mach-O name here, at their
    // definitions and every reference in the file.
    if fmt == ObjFmt::MachO && is_x86_64 {
        for &sym in &globals {
            if !sym.starts_with('_') && !globals.contains(format!("_{sym}").as_str()) {
                rewrites.insert(sym.to_owned(), format!("_{sym}"));
            }
        }
    }

    let mut out = String::with_capacity(src.len() + 256);
    let mut emitted_first_global = false;
    for line in filtered {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(".global ").or_else(|| trimmed.strip_prefix(".globl "))
            && let Some(sym) = rest.split_whitespace().next()
            && drop_globals.contains(sym)
        {
            continue;
        }
        if let Some(lbl) = defined_label(trimmed)
            && trimmed == format!("{lbl}:")
        {
            if drop_globals.contains(lbl) {
                continue;
            }
            if fmt == ObjFmt::MachO && globals.contains(lbl) {
                if emitted_first_global {
                    out.push_str(".alt_entry ");
                    out.push_str(rewrites.get(lbl).map_or(lbl, String::as_str));
                    out.push('\n');
                } else {
                    emitted_first_global = true;
                }
            }
        }
        if rewrites.is_empty() {
            out.push_str(&line);
        } else {
            push_rewritten_line(&mut out, &line, &rewrites);
        }
        out.push('\n');
    }

    if fmt == ObjFmt::MachO && emitted_first_global {
        // Keep a trailing `*_end` `.alt_entry` strictly inside the file's atom.
        out.push_str(if is_x86_64 { "        ud2\n" } else { "        brk #0\n" });
    }
    if fmt == ObjFmt::Coff && is_x86_64 {
        out = emit_win64_seh(&out, &globals, tag);
    }
    for mac in macros {
        out.push_str(".purgem ");
        out.push_str(mac);
        out.push('\n');
    }
    // Always restore `.text` so subsequent module-level `global_asm!` items or
    // codegen units never inherit `.rodata` or `.static_data`.
    out.push_str(".text\n");
    out
}
