//! PE explorer transport; immutable caller-provided snapshot, no file access.
//! Preferred VA is not a relocated runtime address. Section indices are zero-based.
use crate::{Cancellation,ReadSession,pe_executable as pe,instruction_route as route};
use std::io::{self,Cursor};
pub const MAX_SNAPSHOT:usize=8*1024*1024;
pub const MAX_OUTPUT:usize=2*1024*1024;
pub const VERSION:u8=1;
const BUDGET:u64=1024*1024;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid PE explorer request")}
fn u32v(b:&mut Vec<u8>,n:u32){b.extend_from_slice(&n.to_le_bytes())}
fn u64v(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes())}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
fn inspector(input:&[u8])->io::Result<pe::Inspector<Cursor<&[u8]>>>{
    if input.is_empty()||input.len()>MAX_SNAPSHOT{return Err(invalid())}
    pe::Inspector::open(ReadSession::new(Cursor::new(input),input.len() as u64,BUDGET,Cancellation::default()))
}
/// NDPL: 20-byte header, same counts as NDEL.
/// Accepted row (40 B): section u32, raw name[8], RVA u32, file offset u64,
/// preferred VA u64, size u64. Rejected row (8 B): section, reason, reserved[3].
pub fn catalog(input:&[u8])->io::Result<Vec<u8>>{
    let x=inspector(input)?;
    let mut b=b"NDPL".to_vec();
    b.extend([VERSION,match x.selection(){route::Selection::Exact(a)=>arch(a),route::Selection::ArmStateRequired=>6},0,0]);
    u32v(&mut b,input.len() as u32);u32v(&mut b,x.regions().len() as u32);u32v(&mut b,x.rejected().len() as u32);
    for r in x.regions(){
        u32v(&mut b,r.section as u32);b.extend_from_slice(&r.name);u32v(&mut b,r.rva);
        u64v(&mut b,r.file_offset);u64v(&mut b,r.address);u64v(&mut b,r.size);
    }
    for r in x.rejected(){
        u32v(&mut b,r.section as u32);
        b.extend([match r.reason{pe::Exclusion::NotCode=>1,pe::Exclusion::NoFileBackedVirtualBytes=>2},0,0,0]);
    }
    if b.len()>MAX_OUTPUT{return Err(invalid())}
    Ok(b)
}
/// NDPW: 80-byte header: magic/version/arch/stop/next flag, section u32,
/// RVA u32, relative/file offset/preferred VA/remaining/next relative u64,
/// requested/consumed/rows/raw length/NDIM length/NDOP length u32.
/// Payload: raw, NDIM, NDOP. No continuation on partial decodes.
pub fn window(input:&[u8],section:u32,relative:u64,length:usize,state:u8)->io::Result<Vec<u8>>{
    let state=match state{0=>None,1=>Some(route::ArmState::Arm),2=>Some(route::ArmState::Thumb),_=>return Err(invalid())};
    let mut x=inspector(input)?;
    let w=x.decode_window(section as usize,relative,length,state)?;
    let mut b=b"NDPW".to_vec();
    b.extend([VERSION,arch(w.architecture),match w.stop{pe::WindowStop::Complete=>0,pe::WindowStop::Unsupported=>1,pe::WindowStop::Truncated=>2},w.next_relative.is_some() as u8]);
    u32v(&mut b,section);u32v(&mut b,w.rva);
    for n in [w.relative,w.file_offset,w.address,w.section_remaining,w.next_relative.unwrap_or(0)]{u64v(&mut b,n)}
    for n in [w.requested,w.consumed,w.rows,w.raw().len(),w.metadata().len(),w.operands().len()]{u32v(&mut b,n as u32)}
    b.extend_from_slice(w.raw());b.extend_from_slice(w.metadata());b.extend_from_slice(w.operands());
    if b.len()>MAX_OUTPUT{return Err(invalid())}
    Ok(b)
}
