//! Conservative local control-transfer projection over an explicitly selected decoder.
//! No execution, emulation, recursive traversal, or inferred indirect targets.
//! Thumb entry IT state is not known: predicate context remains unverified.
use crate::{instruction_route as route,x86_decode as x,a32_decode as a,thumb_decode as t,aarch64_decode as z};
pub const MAX_INPUT:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stop{Complete,Unsupported,Truncated}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Length,Decode(route::DecodeError),Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Target{Address(u64),Overflow,Indirect}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Transfer{Sequential,Jump(Target),Call(Target),Return,Trap,Unknown}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Predicate{Unconditional,Condition(u8),RegisterTest,ThumbContextUnverified}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Row{pub address:u64,pub offset:usize,pub length:usize,pub transfer:Transfer,pub predicate:Predicate}
#[derive(Debug,PartialEq,Eq)]
pub struct Page{pub architecture:route::Architecture,pub consumed:usize,pub stop:Stop,pub rows:Vec<Row>}
fn xt(v:x::Target)->Target{match v{x::Target::Address(n)=>Target::Address(n),x::Target::Overflow=>Target::Overflow}}
fn at(v:a::Target)->Target{match v{a::Target::Address(n)=>Target::Address(u64::from(n)),a::Target::Overflow=>Target::Overflow}}
fn tt(v:t::Target)->Target{match v{t::Target::Address(n)=>Target::Address(u64::from(n)),t::Target::Overflow=>Target::Overflow}}
fn zt(v:z::Target)->Target{match v{z::Target::Address(n)=>Target::Address(n),z::Target::Overflow=>Target::Overflow}}
fn branch(call:bool,target:Target)->Transfer{if call{Transfer::Call(target)}else{Transfer::Jump(target)}}
fn x86(i:&x::Instruction)->(Transfer,Predicate){
    use x::Op::*;
    match i.op{
        Branch{call,condition,target}=>(branch(call,xt(target)),condition.map_or(Predicate::Unconditional,Predicate::Condition)),
        Return=>(Transfer::Return,Predicate::Unconditional),
        Breakpoint=>(Transfer::Trap,Predicate::Unconditional),
        _=>(Transfer::Sequential,Predicate::Unconditional),
    }
}
fn arm(i:a::Instruction)->(Transfer,Predicate){
    use a::Op::*;
    let transfer=match i.op{
        Unknown=>Transfer::Unknown,
        Branch{link,target}=>branch(link,at(target)),
        Exchange{link,..}=>branch(link,Target::Indirect),
        DataImmediate{destination:Some(15),..}|DataRegister{destination:Some(15),..}|DataRegisterShift{destination:Some(15),..}
        |Multiply{destination:15,..}|LongMultiply{high:15,..}|LongMultiply{low:15,..}
        |MemoryImmediate{load:true,register:15,..}|MemoryRegister{load:true,register:15,..}
        |MemoryWriteback{load:true,register:15,..}|ExtraMemory{load:true,register:15,..}=>Transfer::Jump(Target::Indirect),
        BlockTransfer{load:true,list,..} if list&0x8000!=0=>Transfer::Jump(Target::Indirect),
        MemoryWriteback{base:15,..}|BlockTransfer{base:15,writeback:true,..}=>Transfer::Unknown,
        _=>Transfer::Sequential,
    };
    let predicate=if i.condition==14{Predicate::Unconditional}else{Predicate::Condition(i.condition)};
    (transfer,predicate)
}
fn thumb(i:t::Instruction)->(Transfer,Predicate){
    use t::Op::*;
    let transfer=match i.op{
        Unknown|It{..}=>Transfer::Unknown,
        Branch{link,target,..}=>branch(link,tt(target)),
        Exchange{link,..}=>branch(link,Target::Indirect),
        HighRegister{kind:t::HighKind::Add|t::HighKind::Mov,destination:15,..}|
        WideMove{destination:15,..}|WideAddSub{destination:15,..}|LiteralLoad{register:15,..}=>Transfer::Jump(Target::Indirect),
        StackList{pop:true,list} if list&0x8000!=0=>Transfer::Jump(Target::Indirect),
        _=>Transfer::Sequential,
    };
    (transfer,Predicate::ThumbContextUnverified)
}
fn a64(i:z::Instruction)->(Transfer,Predicate){
    use z::Op::*;
    match i.op{
        Unknown=>(Transfer::Unknown,Predicate::Unconditional),
        Branch{link,target}=>(branch(link,zt(target)),Predicate::Unconditional),
        Conditional{condition,target}=>(Transfer::Jump(zt(target)),Predicate::Condition(condition)),
        CompareBranch{target,..}|TestBranch{target,..}=>(Transfer::Jump(zt(target)),Predicate::RegisterTest),
        RegisterBranch{link,..}=>(branch(link,Target::Indirect),Predicate::Unconditional),
        Return{..}=>(Transfer::Return,Predicate::Unconditional),
        _=>(Transfer::Sequential,Predicate::Unconditional),
    }
}
pub fn decode(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Page,Error>{
    if input.is_empty()||input.len()>MAX_INPUT{return Err(Error::Length)}
    let page=route::decode(architecture,pc,input).map_err(Error::Decode)?;
    let mut rows=Vec::new();let mut offset=0usize;
    let mut append=|address:u64,length:usize,(transfer,predicate):(Transfer,Predicate)|->Result<(),Error>{
        if pc.checked_add(offset as u64)!=Some(address)||length==0||length>15||length>input.len()-offset{return Err(Error::Invariant)}
        rows.push(Row{address,offset,length,transfer,predicate});offset+=length;Ok(())
    };
    let (stop,consumed)=match page{
        route::Page::X86(p)|route::Page::X64(p)=>{
            let stop=match p.stop{x::Stop::Complete=>Stop::Complete,x::Stop::Unsupported{..}=>Stop::Unsupported,x::Stop::Truncated{..}=>Stop::Truncated};
            for i in p.instructions{append(i.address,i.bytes.len(),x86(&i))?}
            (stop,p.consumed)
        },
        route::Page::A32(p)=>{for i in p{append(u64::from(i.address),4,arm(i))?}(Stop::Complete,input.len())},
        route::Page::Thumb(p)=>{for i in p{append(u64::from(i.address),usize::from(i.width()),thumb(i))?}(Stop::Complete,input.len())},
        route::Page::A64(p)=>{for i in p{append(i.address,4,a64(i))?}(Stop::Complete,input.len())},
    };
    if consumed!=offset||(stop==Stop::Complete)!=(offset==input.len()){return Err(Error::Invariant)}
    Ok(Page{architecture,consumed,stop,rows})
}
