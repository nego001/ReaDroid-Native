//! NDXR v1. Explicit little-endian paged cross-reference transport.
use crate::{cross_reference as x,cross_reference_index as i,control_transfer as f,instruction_route as route,x86_decode::Segment};
pub const VERSION:u8=1;
pub const MAX_INPUT:usize=x::MAX_INPUT;
pub const HEADER:usize=64;
pub const RECORD:usize=32;
pub const MAX_OUTPUT:usize=HEADER+i::MAX_PAGE*RECORD;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{InvalidQuery,Index(i::Error),Invariant}
fn u16v(out:&mut Vec<u8>,n:usize)->Result<(),Error>{out.extend_from_slice(&u16::try_from(n).map_err(|_|Error::Invariant)?.to_le_bytes());Ok(())}
fn u32v(out:&mut Vec<u8>,n:usize)->Result<(),Error>{out.extend_from_slice(&u32::try_from(n).map_err(|_|Error::Invariant)?.to_le_bytes());Ok(())}
fn u64v(out:&mut Vec<u8>,n:u64){out.extend_from_slice(&n.to_le_bytes());}
fn seg(s:Segment)->u8{match s{Segment::Es=>1,Segment::Cs=>2,Segment::Ss=>3,Segment::Ds=>4,Segment::Fs=>5,Segment::Gs=>6}}
fn parse_seg(s:u8)->Result<Segment,Error>{match s{1=>Ok(Segment::Es),2=>Ok(Segment::Cs),3=>Ok(Segment::Ss),4=>Ok(Segment::Ds),5=>Ok(Segment::Fs),6=>Ok(Segment::Gs),_=>Err(Error::InvalidQuery)}}
fn query(mode:u8,segment:u8,key:u64)->Result<i::Query,Error>{
    use i::Query::*;
    match (mode,segment,key){
        (1,0,a)=>Ok(SourceAddress(a)),
        (2,0,n) if n<MAX_INPUT as u64=>Ok(SourceRow(n as usize)),
        (3,0,a)=>Ok(TargetAddress(a)),
        (4,s,a)=>Ok(SegmentOffset{segment:parse_seg(s)?,offset:a}),
        (5,0,0)=>Ok(Indirect),(6,0,0)=>Ok(Overflow),
        _=>Err(Error::InvalidQuery),
    }
}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
fn stop(s:f::Stop)->u8{match s{f::Stop::Complete=>0,f::Stop::Unsupported=>1,f::Stop::Truncated=>2}}
fn pred(p:f::Predicate)->(u8,u8){match p{f::Predicate::Unconditional=>(0,0),f::Predicate::Condition(v)=>(1,v),f::Predicate::RegisterTest=>(2,0),f::Predicate::ThumbContextUnverified=>(3,0)}}
fn kind(k:x::Kind)->u8{match k{x::Kind::Jump=>1,x::Kind::Call=>2,x::Kind::AddressMaterialization=>3,x::Kind::LiteralMemory=>4,x::Kind::IpRelativeOperand=>5}}
fn target(t:x::Target)->(u8,u8,u64){match t{x::Target::Address(a)=>(1,0,a),x::Target::SegmentRelative{offset,segment}=>(2,seg(segment),offset),x::Target::Overflow=>(3,0,0),x::Target::Indirect=>(4,0,0)}}
fn location(l:x::Location)->u8{match l{x::Location::DecodedBoundary=>1,x::Location::DecodedInterior=>2,x::Location::UndecodedTail=>3,x::Location::OutsideWindow=>4,x::Location::Unresolved=>5}}
/// Header: magic[4], version, arch, stop, has_next; pc:u64; requested,
/// consumed, all_refs, unknown_rows, unprojected_rows, start, total, count,
/// next:u32; query mode, segment, reserved[2]; key:u64.
/// Record: id:u32, row:u16, offset:u16, address:u64, length, operand
/// (255 absent), kind, target kind, segment, location, predicate, value,
/// target payload:u64. Cursor is query-relative; no snapshot retained.
pub fn encode(architecture:route::Architecture,pc:u64,input:&[u8],mode:u8,segment:u8,key:u64,start:usize,limit:usize)->Result<Vec<u8>,Error>{
    let q=query(mode,segment,key)?;
    if limit==0||limit>i::MAX_PAGE||start>x::MAX_REFERENCES{return Err(Error::InvalidQuery)}
    let index=i::Index::open(architecture,pc,input).map_err(Error::Index)?;
    let page=index.page(q,start,limit).map_err(Error::Index)?;
    let a=index.analysis();
    let mut out=b"NDXR".to_vec();out.extend([VERSION,arch(architecture),stop(a.stop),page.next.is_some() as u8]);
    u64v(&mut out,pc);
    for n in [a.requested,a.consumed,a.references.len(),a.unknown_rows,a.unprojected_rows,start,page.total,page.matches.len(),page.next.unwrap_or(0)]{u32v(&mut out,n)?;}
    out.extend([mode,segment,0,0]);u64v(&mut out,key);
    if out.len()!=HEADER{return Err(Error::Invariant)}
    for m in page.matches{
        let r=m.reference;let (t,s,payload)=target(r.target);let (p,v)=pred(r.predicate);
        if r.source_length==0||r.source_length>15||r.operand.is_some_and(|n|n>=8){return Err(Error::Invariant)}
        u32v(&mut out,m.id)?;u16v(&mut out,r.source_row)?;u16v(&mut out,r.source_offset)?;u64v(&mut out,r.source_address);
        out.extend([r.source_length as u8,r.operand.map_or(255,|n|n as u8),kind(r.kind),t,s,location(r.location),p,v]);
        u64v(&mut out,payload);
    }
    if out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    Ok(out)
}
