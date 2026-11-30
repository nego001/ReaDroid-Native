//! NDCF v1: explicit little-endian candidate graph transport.
//! No native struct layouts, guessed destinations or execution.
use crate::{basic_blocks as b,control_transfer as f,control_flow_graph as g,instruction_route as route};
pub const VERSION:u8=1;
pub const MAX_INPUT:usize=f::MAX_INPUT;
pub const MAX_OUTPUT:usize=32+MAX_INPUT*24+MAX_INPUT*3*16;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Analysis(f::Error),Invariant}
fn u16v(out:&mut Vec<u8>,v:usize)->Result<(),Error>{out.extend_from_slice(&u16::try_from(v).map_err(|_|Error::Invariant)?.to_le_bytes());Ok(())}
fn u32v(out:&mut Vec<u8>,v:usize)->Result<(),Error>{out.extend_from_slice(&u32::try_from(v).map_err(|_|Error::Invariant)?.to_le_bytes());Ok(())}
fn u64v(out:&mut Vec<u8>,v:u64){out.extend_from_slice(&v.to_le_bytes());}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
fn stop(s:f::Stop)->u8{match s{f::Stop::Complete=>0,f::Stop::Unsupported=>1,f::Stop::Truncated=>2}}
fn predicate(p:f::Predicate)->(u8,u8){match p{f::Predicate::Unconditional=>(0,0),f::Predicate::Condition(n)=>(1,n),f::Predicate::RegisterTest=>(2,0),f::Predicate::ThumbContextUnverified=>(3,0)}}
fn end(e:b::End)->u8{match e{
    b::End::NextLeader=>0,b::End::DecodedBoundary(_)=>1,
    b::End::Transfer(t,_)=>match t{f::Transfer::Sequential=>2,f::Transfer::Jump(_)=>3,f::Transfer::Call(_)=>4,f::Transfer::Return=>5,f::Transfer::Trap=>6,f::Transfer::Unknown=>7},
}}
fn kind(k:g::Kind)->u8{match k{g::Kind::Sequential=>0,g::Kind::Jump=>1,g::Kind::Call=>2,g::Kind::PossibleReturn=>3,g::Kind::PredicateFalse=>4,g::Kind::Return=>5,g::Kind::Trap=>6,g::Kind::Unknown=>7}}
fn destination(d:g::Destination)->(u8,u64){use g::Destination::*;match d{
    Block(i)=>(0,i as u64),InteriorInstruction(a)=>(1,a),Undecoded(a)=>(2,a),OutsideWindow(a)=>(3,a),
    Indirect=>(4,0),Overflow=>(5,0),Return=>(6,0),Trap=>(7,0),Unknown=>(8,0),EndOfWindow=>(9,0),
}}
/// Header 32: magic, version, arch, stop, reserved; PC u64;
/// requested, consumed, block count, edge count u32.
/// Block 24: address u64; offset,length,first row,row count u16;
/// end,predicate,predicate value,reserved u8; first edge,edge count u16.
/// Edge 16: source block u16; kind,destination,predicate,value u8;
/// reserved u16; destination payload u64 (block index or unsigned address).
pub fn encode(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Vec<u8>,Error>{
    let graph=g::analyze(architecture,pc,input).map_err(Error::Analysis)?;
    let a=&graph.analysis;
    if a.blocks.len()>MAX_INPUT||graph.edges.len()>a.blocks.len()*3{return Err(Error::Invariant)}
    let mut out=b"NDCF".to_vec();out.extend([VERSION,arch(architecture),stop(a.page.stop),0]);
    u64v(&mut out,pc);
    for n in [input.len(),a.page.consumed,a.blocks.len(),graph.edges.len()]{u32v(&mut out,n)?;}
    let mut edge_index=0;
    for (i,block) in a.blocks.iter().enumerate(){
        let tail=a.page.rows.get(block.first_row+block.row_count-1).ok_or(Error::Invariant)?;
        let (p,v)=predicate(tail.predicate);
        u64v(&mut out,block.address);
        for n in [block.offset,block.length,block.first_row,block.row_count]{u16v(&mut out,n)?;}
        out.extend([end(block.end),p,v,0]);
        let count=graph.outgoing(i).len();
        if !(1..=3).contains(&count){return Err(Error::Invariant)}
        u16v(&mut out,edge_index)?;u16v(&mut out,count)?;
        edge_index+=count;
    }
    if edge_index!=graph.edges.len(){return Err(Error::Invariant)}
    for e in graph.edges{
        let (d,value)=destination(e.destination);
        if e.from>=a.blocks.len()||(d==0&&value>=a.blocks.len() as u64){return Err(Error::Invariant)}
        let (p,v)=predicate(e.predicate);
        u16v(&mut out,e.from)?;out.extend([kind(e.kind),d,p,v,0,0]);u64v(&mut out,value);
    }
    if out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    Ok(out)
}
