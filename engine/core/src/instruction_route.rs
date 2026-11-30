//! Explicit static instruction routing. No executable discovery, mapping,
//! guessing from instruction bytes, execution, or automatic ARM state switching.
use crate::{a32_decode as a32, aarch64_decode as a64, elf_structure as elf,
    pe_structure as pe, thumb_decode as thumb, x86_decode as x86};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Architecture { X86, X64, A32, Thumb, A64 }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ArmState { Arm, Thumb }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Selection { Exact(Architecture), ArmStateRequired }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum RouteError { UnverifiedHeader, UnsupportedMachine, ClassMismatch, UnsupportedByteOrder, ArmStateRequired, ConflictingState }

/// A checked structural header is evidence of declared machine, not evidence
/// that a particular byte range contains instructions or is authorized.
pub fn select_elf(v: &elf::Verdict) -> Result<Selection,RouteError> {
    let elf::Verdict::Checked(image) = v else { return Err(RouteError::UnverifiedHeader); };
    if image.order != elf::Order::Little { return Err(RouteError::UnsupportedByteOrder); }
    use Architecture::*;
    use elf::Class::*;
    let (class, selection) = match image.machine {
        3 => (Elf32, Selection::Exact(X86)),
        62 => (Elf64, Selection::Exact(X64)),
        40 => (Elf32, Selection::ArmStateRequired),
        183 => (Elf64, Selection::Exact(A64)),
        _ => return Err(RouteError::UnsupportedMachine),
    };
    if image.class != class { return Err(RouteError::ClassMismatch); }
    // Do not assume BE8 instruction/data byte-order semantics from a LE header.
    if image.machine == 40 && image.flags & 0x0080_0000 != 0 { return Err(RouteError::UnsupportedByteOrder); }
    Ok(selection)
}

pub fn select_pe(v: &pe::Verdict) -> Result<Selection,RouteError> {
    let pe::Verdict::Checked(image) = v else { return Err(RouteError::UnverifiedHeader); };
    use Architecture::*;
    use pe::Kind::*;
    let (kind, selection) = match image.machine {
        0x014c => (Pe32, Selection::Exact(X86)),
        0x8664 => (Pe32Plus, Selection::Exact(X64)),
        0x01c0 => (Pe32, Selection::ArmStateRequired),
        0x01c2 | 0x01c4 => (Pe32, Selection::Exact(Thumb)),
        0xaa64 => (Pe32Plus, Selection::Exact(A64)),
        _ => return Err(RouteError::UnsupportedMachine),
    };
    if image.kind != kind { return Err(RouteError::ClassMismatch); }
    Ok(selection)
}

pub fn resolve(selection: Selection, state: Option<ArmState>) -> Result<Architecture,RouteError> {
    match (selection,state) {
        (Selection::ArmStateRequired,Some(ArmState::Arm)) => Ok(Architecture::A32),
        (Selection::ArmStateRequired,Some(ArmState::Thumb)) => Ok(Architecture::Thumb),
        (Selection::ArmStateRequired,None) => Err(RouteError::ArmStateRequired),
        (Selection::Exact(a),None) => Ok(a),
        (Selection::Exact(Architecture::A32),Some(ArmState::Arm)) => Ok(Architecture::A32),
        (Selection::Exact(Architecture::Thumb),Some(ArmState::Thumb)) => Ok(Architecture::Thumb),
        _ => Err(RouteError::ConflictingState),
    }
}

/// Preserve architecture-specific semantics: x86 returns verified prefix and
/// stop; ARM decoders retain Unknown rows; Thumb may return truncation error.
/// No conversion of Unknown to valid instruction, no implicit IT context.
#[derive(Debug,PartialEq,Eq)]
pub enum Page {
    X86(x86::Page), X64(x86::Page),
    A32(Vec<a32::Instruction>), Thumb(Vec<thumb::Instruction>), A64(Vec<a64::Instruction>),
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum DecodeError { AddressWidth, X86(x86::Error), A32(a32::Error), Thumb(thumb::Error), A64(a64::Error) }

/// PC is a logical coordinate, not an address to access. Caller supplies
/// authorized bytes and a known instruction boundary.
pub fn decode(architecture: Architecture, pc:u64, bytes:&[u8]) -> Result<Page,DecodeError> {
    let pc32=||u32::try_from(pc).map_err(|_|DecodeError::AddressWidth);
    match architecture {
        Architecture::X86 => x86::decode(x86::Mode::X86,pc,bytes).map(Page::X86).map_err(DecodeError::X86),
        Architecture::X64 => x86::decode(x86::Mode::X64,pc,bytes).map(Page::X64).map_err(DecodeError::X86),
        Architecture::A32 => a32::decode(pc32()?,bytes).map(Page::A32).map_err(DecodeError::A32),
        Architecture::Thumb => thumb::decode(pc32()?,bytes).map(Page::Thumb).map_err(DecodeError::Thumb),
        Architecture::A64 => a64::decode(pc,bytes).map(Page::A64).map_err(DecodeError::A64),
    }
}
