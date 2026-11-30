//! Bounded, read-only ELF explorer transport for caller-owned immutable snapshots.
//! This deliberately does not accept paths, descriptors or unbounded inputs.
use crate::{Cancellation,ReadSession,elf_executable as elf,instruction_route as route};
use std::io::{self,Cursor};
pub const MAX_SNAPSHOT:usize=8*1024*1024;
pub const MAX_OUTPUT:usize=2*1024*1024;
const BUDGET:u64=1024*1024;
pub const VERSION:u8=1;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid ELF explorer request")}
fn u32v(b:&mut Vec<u8>,n:u32){b.extend_from_slice(&n.to_le_bytes())}
fn u64v(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes())}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
fn inspector(input:&[u8])->io::Result<elf::Inspector<Cursor<&[u8]>>>{
    if input.is_empty()||input.len()>MAX_SNAPSHOT{return Err(invalid())}
    elf::Inspector::open(ReadSession::new(Cursor::new(input),input.len() as u64,BUDGET,Cancellation::default()))
}
/// NDEL: magic, version, architecture (6 = ARM state required), reserved[2],
/// input size u32, accepted count u32, rejected count u32.
/// Accepted row: section u32, file offset u64, VA u64, size u64.
/// Rejected row: section u32, reason u8, reserved[3].
pub fn catalog(input:&[u8])->io::Result<Vec<u8>>{
    let x=inspector(input)?;
    let mut b=b"NDEL".to_vec();
    b.extend([VERSION,match x.selection(){route::Selection::Exact(a)=>arch(a),route::Selection::ArmStateRequired=>6},0,0]);
    u32v(&mut b,input.len() as u32);u32v(&mut b,x.regions().len() as u32);u32v(&mut b,x.rejected().len() as u32);
    for r in x.regions(){u32v(&mut b,r.section as u32);u64v(&mut b,r.file_offset);u64v(&mut b,r.address);u64v(&mut b,r.size);}
    for r in x.rejected(){
        u32v(&mut b,r.section as u32);
        b.extend([match r.reason{elf::Exclusion::NotCodeSection=>1,elf::Exclusion::NotMapped=>2,elf::Exclusion::AmbiguousMapping=>3,elf::Exclusion::NonExecutableMapping=>4},0,0,0]);
    }
    if b.len()>MAX_OUTPUT{return Err(invalid())}
    Ok(b)
}
/// NDEW: magic, version, architecture, stop, next-present flag; section u32;
/// section relative offset, file offset, VA, remaining and next relative (u64);
/// requested, consumed, row count, raw length, NDIM length, NDOP length (u32);
/// then raw, NDIM, NDOP. Header is 76 bytes. Absent next is encoded as zero.
/// Each request revalidates the same supplied snapshot; no persistent handle.
pub fn window(input:&[u8],section:u32,relative:u64,length:usize,state:u8)->io::Result<Vec<u8>>{
    let state=match state{0=>None,1=>Some(route::ArmState::Arm),2=>Some(route::ArmState::Thumb),_=>return Err(invalid())};
    let mut x=inspector(input)?;
    let w=x.decode_window(section as usize,relative,length,state)?;
    let mut b=b"NDEW".to_vec();
    b.extend([VERSION,arch(w.architecture),match w.stop{elf::WindowStop::Complete=>0,elf::WindowStop::Unsupported=>1,elf::WindowStop::Truncated=>2},w.next_relative.is_some() as u8]);
    u32v(&mut b,section);
    for n in [w.relative,w.file_offset,w.address,w.section_remaining,w.next_relative.unwrap_or(0)]{u64v(&mut b,n)}
    for n in [w.requested,w.consumed,w.rows,w.raw().len(),w.metadata().len(),w.operands().len()]{u32v(&mut b,n as u32)}
    b.extend_from_slice(w.raw());b.extend_from_slice(w.metadata());b.extend_from_slice(w.operands());
    if b.len()>MAX_OUTPUT{return Err(invalid())}
    Ok(b)
}
