use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufWriter, Write},
    path::Path,
};

use capstone::{arch::x86::ArchMode, arch::x86::ArchSyntax::Intel, prelude::*};
use goblin::{Object, pe::PE};

const NTDLL: &str = "C:\\Windows\\System32\\ntdll.dll";
const OUT_FILE: &str = "diz.txt";

fn main() {
    let data = fs::read(Path::new(NTDLL)).expect("Failed to read file");
    match Object::parse(&data).expect("Failed to parse PE") {
        Object::PE(pe) => disassemble(&pe, &data),
        _ => eprintln!("Not a PE file"),
    }
}

fn rva_to_offset(pe: &PE, rva: usize) -> Option<usize> {
    pe.sections.iter().find_map(|s| {
        let start = s.virtual_address as usize;
        let end = start + s.size_of_raw_data as usize;
        (rva >= start && rva < end).then(|| rva - start + s.pointer_to_raw_data as usize)
    })
}

fn parse_imm(op: &str) -> Option<u32> {
    let s = op.trim_start_matches("eax, ").trim();
    if s.starts_with("0x") {
        u32::from_str_radix(&s[2..], 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn build_syscall_mapping(pe: &PE, data: &[u8]) -> HashMap<u32, String> {
    let mode = if pe.is_64 {
        ArchMode::Mode64
    } else {
        ArchMode::Mode32
    };
    let cs = Capstone::new()
        .x86()
        .mode(mode)
        .syntax(Intel)
        .detail(true)
        .build()
        .expect("Failed to build Capstone");

    let mut mapping = HashMap::new();

    for export in &pe.exports {
        let name = match export.name {
            Some(n) if n.starts_with("Nt") || n.starts_with("Zw") => n,
            _ => continue,
        };
        let rva = match export.rva {
            0 => continue,
            r => r,
        };
        let offset = match rva_to_offset(pe, rva) {
            Some(o) => o,
            None => continue,
        };
        let end = (offset + 32).min(data.len());
        if offset >= data.len() {
            continue;
        }

        let Ok(insns) = cs.disasm_all(&data[offset..end], rva as u64) else {
            continue;
        };

        for insn in insns.iter() {
            let m = insn.mnemonic().unwrap_or("");
            let op = insn.op_str().unwrap_or("");
            if m == "mov" && op.starts_with("eax, ") {
                if let Some(ssn) = parse_imm(op) {
                    mapping.entry(ssn).or_insert_with(|| name.to_string());
                }
                break;
            }
        }
    }

    if mapping.is_empty() {
        eprintln!("[!] No Nt/Zw syscall stubs resolved, is this ntdll.dll?");
    } else {
        println!("[+] Resolved {} SSN mappings", mapping.len());
        let mut sorted: Vec<_> = mapping.iter().collect();
        sorted.sort_by_key(|(ssn, _)| *ssn);
        for (ssn, name) in sorted.iter().take(5) {
            println!("    {:#06x} -> {}", ssn, name);
        }
    }

    mapping
}

fn disassemble(pe: &PE, data: &[u8]) {
    let mode = if pe.is_64 {
        ArchMode::Mode64
    } else {
        ArchMode::Mode32
    };
    let mut cs = Capstone::new()
        .x86()
        .mode(mode)
        .syntax(Intel)
        .detail(true)
        .build()
        .expect("Failed to build Capstone");
    let _ = cs.set_skipdata(true);

    let ssn_map = build_syscall_mapping(pe, data);
    let mut writer =
        BufWriter::new(fs::File::create(OUT_FILE).expect("Failed to create output file"));

    for section in &pe.sections {
        let section_name = match section.name() {
            Ok(n) if n.contains(".text") => n,
            _ => continue,
        };

        let offset = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;

        if offset + size > data.len() {
            eprintln!("Warning: {} out of bounds, skipping", section_name);
            continue;
        }

        let bytes = &data[offset..offset + size];
        let vaddr = pe.image_base as u64 + section.virtual_address as u64;

        println!(
            "Scanning: {} @ 0x{:x} ({} bytes)",
            section_name, vaddr, size
        );

        let all_insns = match cs.disasm_all(bytes, vaddr) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("Disassembly failed: {}", e);
                continue;
            }
        };

        let insns: Vec<_> = all_insns.iter().collect();
        println!("[{}] {} instructions total", section_name, insns.len());

        let mut i = 0;
        let mut stub_count = 0;
        let mut seen_ssn: HashSet<u32> = HashSet::new();

        while i < insns.len() {
            let m = insns[i].mnemonic().unwrap_or("");
            let op = insns[i].op_str().unwrap_or("");

            if !(m == "mov" && op == "r10, rcx") {
                i += 1;
                continue;
            }

            let stub_start = i;
            let mut lines: Vec<String> = Vec::new();
            let mut last_eax: Option<u32> = None;
            let mut found_syscall = false;
            let mut stub_ssn: Option<u32> = None;
            let mut j = stub_start;

            while j < insns.len() && j < stub_start + 30 {
                let m = insns[j].mnemonic().unwrap_or("");
                let op = insns[j].op_str().unwrap_or("");
                let addr = insns[j].address();

                if m == "mov" && op.starts_with("eax, ") {
                    last_eax = parse_imm(op);
                    lines.push(format!("  0x{:012x}:  {:8} {}", addr, m, op));
                } else if m == "syscall" {
                    found_syscall = true;
                    stub_ssn = last_eax;
                    let annotation = match last_eax {
                        Some(ssn) => match ssn_map.get(&ssn) {
                            Some(name) => format!(
                                "\n  0x{:012x}:  {:8}\t; SSN = {} ({:#x}) ({})\n",
                                addr, m, ssn, ssn, name
                            ),
                            None => format!(
                                "\n  0x{:012x}:  {:8}\t; SSN = {} ({:#x})\n",
                                addr, m, ssn, ssn
                            ),
                        },
                        None => format!("\n  0x{:012x}:  {:8}\n", addr, m),
                    };
                    lines.push(annotation);
                    last_eax = None;
                } else if m == "ret" || m == "retn" {
                    lines.push(format!("  0x{:012x}:  {:8} {}", addr, m, op));
                    j += 1;
                    break;
                } else {
                    lines.push(format!("  0x{:012x}:  {:8} {}", addr, m, op));
                }

                j += 1;
            }

            if found_syscall {
                let is_duplicate = stub_ssn.map_or(false, |ssn| !seen_ssn.insert(ssn));
                if !is_duplicate {
                    stub_count += 1;
                    writeln!(writer, "; --- Stub #{} ---", stub_count).unwrap();
                    for line in &lines {
                        writeln!(writer, "{}", line).unwrap();
                    }
                    writeln!(writer).unwrap();
                }
            }

            i = j;
        }

        println!(
            "[{}] {} unique syscall stubs written",
            section_name, stub_count
        );
    }

    println!("Done. Written to diz.txt");
}
