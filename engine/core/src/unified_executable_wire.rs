//! Versioned universal executable transport over the checked ELF/PE facade.
//! All integers are little-endian. No path, loader, relocation or raw fallback.
use crate::{Cancellation,ReadSession,unified_executable as u,instruction_route as route,elf_executable as elf,pe_executable as pe};
use std::io::{self,Cursor};
pub const VERSION:u8=1;
pub const MAX_SNAPSHOT:usize=8*1024*1024;
pub const MAX_OUTPUT:usize=2*1024*1024;
const BUDGET:u64=1024*1024;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid universal executable request")}
fn u32v(b:&mut Vec<u8>,n:u32){b.extend_from_slice(&n.to_le_bytes())}
fn u64v(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes())}
fn format(f:u::Format)->u8{match f{u::Format::Elf=>1,u::Format::Pe=>2}}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
fn section(id:u::SectionId)->usize{match id{u::SectionId::Elf(s)|u::SectionId::Pe(s)=>s}}
fn rva(c:u::Coordinates)->u32{match c{u::Coordinates::Elf{..}=>0,u::Coordinates::Pe{rva,..}=>rva}}
fn inspector(input:&[u8])->io::Result<u::Inspector<Cursor<&[u8]>>>{
    if input.is_empty()||input.len()>MAX_SNAPSHOT{return Err(invalid())}
    u::Inspector::open(ReadSession::new(Cursor::new(input),input.len() as u64,BUDGET,Cancellation::default()))
}
fn bounded(b:Vec<u8>)->io::Result<Vec<u8>>{if b.len()>MAX_OUTPUT{Err(invalid())}else{Ok(b)}}
/// NDUC: 20-byte header: magic, version, format, architecture, reserved,
/// input length u32, accepted/rejected counts u32. Accepted row (40 bytes):
/// section u32, name[8], RVA u32, file offset/VA/size u64.
/// ELF name and RVA fields are zero (absent, not actual coordinates).
/// Rejected row: section u32, format-local reason u8, reserved[3].
pub fn catalog(input:&[u8])->io::Result<Vec<u8>>{
    let x=inspector(input)?;let c=x.catalog();
    let mut b=b"NDUC".to_vec();
    b.extend([VERSION,format(c.format),match c.selection{route::Selection::Exact(a)=>arch(a),route::Selection::ArmStateRequired=>6},0]);
    u32v(&mut b,input.len() as u32);u32v(&mut b,c.regions.len() as u32);u32v(&mut b,c.rejected.len() as u32);
    for r in &c.regions{
        u32v(&mut b,section(r.id) as u32);b.extend_from_slice(&r.name.unwrap_or([0;8]));
        u32v(&mut b,rva(r.coordinates));u64v(&mut b,r.file_offset);u64v(&mut b,r.coordinates.address());u64v(&mut b,r.size);
    }
    for r in &c.rejected{
        u32v(&mut b,section(r.id) as u32);
        let reason=match r.reason{
            u::Exclusion::Elf(e)=>match e{elf::Exclusion::NotCodeSection=>1,elf::Exclusion::NotMapped=>2,elf::Exclusion::AmbiguousMapping=>3,elf::Exclusion::NonExecutableMapping=>4},
            u::Exclusion::Pe(e)=>match e{pe::Exclusion::NotCode=>1,pe::Exclusion::NoFileBackedVirtualBytes=>2},
        };
        b.extend([reason,0,0,0]);
    }
    bounded(b)
}
/// NDUW: 84-byte header: magic, version, format, arch, stop, next flag,
/// reserved[3], section u32, RVA u32 (zero for ELF), relative/file offset/VA/
/// section remaining/next relative u64, requested/consumed/rows/raw length/
/// NDIM length/NDOP length u32. Payload is raw, NDIM, NDOP.
/// Explicit format must match catalog and source, never inferred from section index.
pub fn window(input:&[u8],expected_format:u8,index:u32,relative:u64,length:usize,state:u8)->io::Result<Vec<u8>>{
    let id=match expected_format{1=>u::SectionId::Elf(index as usize),2=>u::SectionId::Pe(index as usize),_=>return Err(invalid())};
    let state=match state{0=>None,1=>Some(route::ArmState::Arm),2=>Some(route::ArmState::Thumb),_=>return Err(invalid())};
    let mut x=inspector(input)?;
    if format(x.catalog().format)!=expected_format{return Err(invalid())}
    let w=x.decode_window(id,relative,length,state)?;let s=w.summary();
    let mut b=b"NDUW".to_vec();
    b.extend([VERSION,expected_format,arch(s.architecture),match s.stop{u::WindowStop::Complete=>0,u::WindowStop::Unsupported=>1,u::WindowStop::Truncated=>2},s.next_relative.is_some() as u8,0,0,0]);
    u32v(&mut b,index);u32v(&mut b,rva(s.coordinates));
    for n in [s.relative,s.file_offset,s.coordinates.address(),s.section_remaining,s.next_relative.unwrap_or(0)]{u64v(&mut b,n)}
    for n in [s.requested,s.consumed,s.rows,w.raw().len(),w.metadata().len(),w.operands().len()]{u32v(&mut b,n as u32)}
    b.extend_from_slice(w.raw());b.extend_from_slice(w.metadata());b.extend_from_slice(w.operands());
    bounded(b)
}
