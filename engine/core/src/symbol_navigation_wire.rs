//! Versioned symbol transport for stable caller-owned executable snapshots.
//! PE continuation is replayed from primary record zero, never arbitrary seek.
use crate::{Cancellation,symbol_navigation as n,unified_executable as u,instruction_route as route};
use std::io;
pub const VERSION:u8=1;
pub const MAX_OUTPUT:usize=64*1024;
pub const MAX_COFF_CURSOR:u64=4096;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid symbol wire request")}
fn u32v(b:&mut Vec<u8>,n:u32){b.extend_from_slice(&n.to_le_bytes())}
fn u64v(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes())}
fn fmt(f:u::Format)->u8{match f{u::Format::Elf=>1,u::Format::Pe=>2}}
fn arch(s:route::Selection)->u8{use route::Architecture::*;match s{
    route::Selection::Exact(X86)=>1,route::Selection::Exact(X64)=>2,route::Selection::Exact(A32)=>3,
    route::Selection::Exact(Thumb)=>4,route::Selection::Exact(A64)=>5,route::Selection::ArmStateRequired=>6}}
fn bounded(b:Vec<u8>)->io::Result<Vec<u8>>{if b.len()>MAX_OUTPUT{Err(invalid())}else{Ok(b)}}
/// NDSC header 16: magic, version, format, architecture, reserved,
/// input length u32, table count u32. ELF table rows: section u32,
/// dynamic flag u8, reserved[3]. PE has one classic COFF source (table=0),
/// even when stripped: empty page distinguishes absence from malformed data.
pub fn catalog(input:&[u8])->io::Result<Vec<u8>>{
    let x=n::Inspector::open(input,Cancellation::default())?;
    let f=fmt(x.catalog().format);
    let tables=if f==1{x.elf_tables()?}else{vec![]};
    let mut b=b"NDSC".to_vec();b.extend([VERSION,f,arch(x.catalog().selection),0]);
    u32v(&mut b,input.len() as u32);u32v(&mut b,if f==1{tables.len() as u32}else{1});
    for t in tables{u32v(&mut b,t.section as u32);b.extend([t.dynamic as u8,0,0,0]);}
    if f==2{u32v(&mut b,0);b.extend([0,0,0,0]);}
    bounded(b)
}
/// NDSP header 40: magic, version, format, has_next, reserved,
/// table u32, count u32, start/total/next u64. Total is raw COFF records
/// including auxiliary records, or ELF symbol count.
/// Entry fixed header 64: source index/raw value u64; mapping status
/// (0 candidate, 1..7 exclusion), name kind (0 absent,1 bytes,2 too long),
/// size-present flag, reserved; name length u32; section/RVA u32;
/// relative/file offset/address/declared size u64; raw name bytes.
/// Rejected rows have zero coordinates; ELF RVA is absent and encoded zero.
pub fn page(input:&[u8],format:u8,table:u32,start:u64,limit:usize)->io::Result<Vec<u8>>{
    if !(1..=2).contains(&format)||limit==0||limit>n::MAX_PAGE{return Err(invalid())}
    if format==2&&(table!=0||start>MAX_COFF_CURSOR){return Err(invalid())}
    let mut x=n::Inspector::open(input,Cancellation::default())?;
    if fmt(x.catalog().format)!=format{return Err(invalid())}
    let p=if format==1{x.elf_page(table as usize,start,limit)?}else{
        // Replay bounded primary records to prove the supplied continuation.
        let mut cursor=0;
        while cursor<start{
            let p=x.coff_next(1)?;
            let next=p.next.unwrap_or(p.total);
            if next<=cursor||next>start{return Err(invalid())}
            cursor=next;
        }
        x.coff_next(limit)?
    };
    let mut b=b"NDSP".to_vec();b.extend([VERSION,format,p.next.is_some() as u8,0]);
    u32v(&mut b,table);u32v(&mut b,p.entries.len() as u32);
    for v in [start,p.total,p.next.unwrap_or(0)]{u64v(&mut b,v)}
    for e in p.entries{
        u64v(&mut b,match e.source{n::Source::Elf{index,..}=>index,n::Source::Coff{record}=>record});
        u64v(&mut b,e.raw_value);
        let (name_kind,name)=match e.name{n::Name::Absent=>(0,vec![]),n::Name::Bytes(v)=>(1,v),n::Name::TooLong=>(2,vec![])};
        let (status,size_present,section,rva,relative,file,address,size)=match e.mapping{
            n::Mapping::Candidate(l)=>{
                let section=match l.section{u::SectionId::Elf(s)|u::SectionId::Pe(s)=>s as u32};
                let rva=match l.coordinates{u::Coordinates::Elf{..}=>0,u::Coordinates::Pe{rva,..}=>rva};
                (0,l.declared_size.is_some() as u8,section,rva,l.relative,l.file_offset,l.coordinates.address(),l.declared_size.unwrap_or(0))
            },
            n::Mapping::Rejected(r)=>{
                use n::Exclusion::*;
                (match r{NotFunction=>1,UndefinedOrSpecial=>2,NonExecutableSection=>3,OutsideRegion=>4,ExtentOutsideRegion=>5,ArmStateUnresolved=>6,Unaligned=>7},0,0,0,0,0,0,0)
            }
        };
        b.extend([status,name_kind,size_present,0]);u32v(&mut b,name.len() as u32);
        u32v(&mut b,section);u32v(&mut b,rva);
        for v in [relative,file,address,size]{u64v(&mut b,v)}
        b.extend_from_slice(&name);
    }
    bounded(b)
}
