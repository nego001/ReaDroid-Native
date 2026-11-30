//! Bounded explicit cross-reference candidates. No memory dereference, relocation,
//! absolute-immediate heuristics, or inferred register values.
use crate::{control_transfer as f,instruction_operands as o,instruction_route as route,x86_decode as x};
pub const MAX_INPUT:usize=f::MAX_INPUT;
pub const MAX_REFERENCES:usize=MAX_INPUT*9;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Transfer(f::Error),Operand(route::DecodeError),Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Kind{Jump,Call,AddressMaterialization,LiteralMemory,IpRelativeOperand}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Target{Address(u64),SegmentRelative{offset:u64,segment:x::Segment},Overflow,Indirect}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Location{DecodedBoundary,DecodedInterior,UndecodedTail,OutsideWindow,Unresolved}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Reference{
    pub source_row:usize,pub source_address:u64,pub source_offset:usize,pub source_length:usize,
    pub operand:Option<usize>,pub kind:Kind,pub target:Target,pub location:Location,pub predicate:f::Predicate,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{
    pub architecture:route::Architecture,pub pc:u64,pub requested:usize,pub consumed:usize,pub stop:f::Stop,
    pub references:Vec<Reference>,pub unknown_rows:usize,pub unprojected_rows:usize,
}
fn from_flow(t:f::Target)->Target{match t{f::Target::Address(a)=>Target::Address(a),f::Target::Overflow=>Target::Overflow,f::Target::Indirect=>Target::Indirect}}
fn from_operand(t:o::Target)->Target{match t{o::Target::Address(a)=>Target::Address(a),o::Target::Overflow=>Target::Overflow}}
fn ip_target(m:x::Memory,segment:Option<x::Segment>)->Option<Target>{
    if !matches!(m.base,x::Base::Rip|x::Base::Eip)||m.index.is_some(){return None}
    m.rip_target.map(|t|match t{
        x::Target::Overflow=>Target::Overflow,
        x::Target::Address(offset)=>match segment{Some(segment)=>Target::SegmentRelative{offset,segment},None=>Target::Address(offset)},
    })
}
fn locate(p:&f::Page,pc:u64,n:usize,t:Target)->Location{
    let Target::Address(address)=t else{return Location::Unresolved};
    let Some(relative)=address.checked_sub(pc) else{return Location::OutsideWindow};
    if relative>=n as u64{return Location::OutsideWindow}
    if relative>=p.consumed as u64{return Location::UndecodedTail}
    if p.rows.binary_search_by_key(&address,|r|r.address).is_ok(){Location::DecodedBoundary}else{Location::DecodedInterior}
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let flow=f::decode(architecture,pc,input).map_err(Error::Transfer)?;
    let operands=o::decode(architecture,pc,input).map_err(Error::Operand)?;
    let stop=match operands.stop{o::Stop::Complete=>f::Stop::Complete,o::Stop::Unsupported=>f::Stop::Unsupported,o::Stop::Truncated=>f::Stop::Truncated};
    if operands.architecture!=architecture||flow.stop!=stop||flow.consumed!=operands.consumed||flow.rows.len()!=operands.rows.len(){return Err(Error::Invariant)}
    let mut references=Vec::new();let mut unknown_rows=0;let mut unprojected_rows=0;
    for (i,(r,p)) in flow.rows.iter().zip(&operands.rows).enumerate(){
        if (r.address,r.offset,r.length)!=(p.address,p.offset,p.length){return Err(Error::Invariant)}
        let mut add=|operand,kind,target|references.push(Reference{source_row:i,source_address:r.address,source_offset:r.offset,source_length:r.length,operand,kind,target,location:locate(&flow,pc,input.len(),target),predicate:r.predicate});
        let transfer=match r.transfer{f::Transfer::Jump(t)=>Some((Kind::Jump,from_flow(t))),f::Transfer::Call(t)=>Some((Kind::Call,from_flow(t))),_=>None};
        if let Some((kind,target))=transfer{add(None,kind,target)}
        match &p.operands{
            o::Projection::Unknown=>unknown_rows+=1,
            o::Projection::NotProjected=>unprojected_rows+=1,
            o::Projection::Explicit(values)=>{
                if values.len()>8{return Err(Error::Invariant)}
                for (j,v) in values.iter().enumerate(){
                    match *v{
                        // The only non-control explicit Target in v1 is A64 PC address materialization.
                        o::Operand::Target(t) if transfer.is_none()&&architecture==route::Architecture::A64&&r.transfer==f::Transfer::Sequential=>
                            add(Some(j),Kind::AddressMaterialization,from_operand(t)),
                        o::Operand::Target(t) if transfer.is_some()=>{
                            if transfer.map(|(_,target)|target)!=Some(from_operand(t)){return Err(Error::Invariant)}
                        },
                        o::Operand::LiteralMemory{target,..}=>add(Some(j),Kind::LiteralMemory,from_operand(target)),
                        o::Operand::X86Memory{address,segment,..}|o::Operand::X86VectorMemory{address,segment,..}=>{
                            if let Some(target)=ip_target(address,segment){add(Some(j),Kind::IpRelativeOperand,target)}
                        },
                        _=>{},
                    }
                }
            }
        }
    }
    if references.len()>MAX_REFERENCES{return Err(Error::Invariant)}
    Ok(Analysis{architecture,pc,requested:input.len(),consumed:flow.consumed,stop:flow.stop,references,unknown_rows,unprojected_rows})
}
