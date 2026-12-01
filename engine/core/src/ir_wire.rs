//! NDIR v1: paged, read-only IR/SSA explorer projection.
//! IDs are local to the exact input window and expression arena.
//! Constants and simplification are independent query modes, not prerequisites.
use crate::{instruction_route::Architecture as A,ir::{self,Op,Type},ir_lifter as l,
    ir_ssa as s,ir_constants as c,ir_simplify as simp,register_alias::Storage};
pub const HEADER:usize=64;
pub const RECORD:usize=120;
pub const MAX_PAGE:usize=128;
pub const MAX_OUTPUT:usize=HEADER+MAX_PAGE*RECORD;
pub const NONE:u32=u32::MAX;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Query,Ssa(s::Error),Constant(c::Error),Simplify(simp::Error),Invariant}
#[derive(Clone,Debug)]
struct Record{v:[u32;8],q:[u64;3],bytes:[u8;64]}
impl Record{
    fn new(v:[u32;8],q:[u64;3])->Self{Self{v,q,bytes:[0;64]}}
    fn write(&self,out:&mut Vec<u8>){
        for n in self.v{out.extend(n.to_le_bytes());}
        for n in self.q{out.extend(n.to_le_bytes());}
        out.extend(self.bytes);
    }
}
fn storage(s:Storage)->u32{match s{Storage::X86(i)=>u32::from(i),Storage::Arm32(i)=>32+u32::from(i),
    Storage::Arm64(i)=>64+u32::from(i),Storage::Arm64Sp=>95}}
fn ty(t:Type)->u32{match t{Type::Bool=>0,Type::Bits(w)=>u32::from(w.bits())}}
fn binary(k:ir::Binary)->u32{use ir::Binary::*;match k{Add=>1,Sub=>2,Mul=>3,And=>4,Or=>5,Xor=>6,Eq=>7,Ult=>8}}
fn shift(k:ir::Shift)->u32{use ir::Shift::*;match k{Left=>1,LogicalRight=>2,ArithmeticRight=>3,RotateLeft=>4,RotateRight=>5}}
fn rule(r:simp::Rule)->u32{use simp::Rule::*;match r{Unchanged=>0,ConstantFold=>1,Identity=>2,Annihilator=>3,
    SelfCancel=>4,DoubleUnary=>5,Select=>6,Extract=>7,Rotate=>8,CombineAdd=>9}}
fn node(id:usize,n:&ir::Node)->Record{
    let mut r=Record::new([id as u32,0,ty(n.ty),NONE,NONE,NONE,0,0],[n.source.unwrap_or(0),0,0]);
    if n.source.is_some(){r.v[7]=1;}
    match &n.op{
        Op::Input{slot,..}=>{r.v[1]=1;r.v[6]=*slot;}
        Op::Constant{little_endian,..}=>{r.v[1]=2;r.v[6]=little_endian.len() as u32;r.bytes[..little_endian.len()].copy_from_slice(little_endian);}
        Op::Boolean(b)=>{r.v[1]=3;r.v[6]=u32::from(*b);}
        Op::Unknown(_)=>r.v[1]=4,
        Op::Binary{op,left,right}=>{r.v[1]=5;r.v[3]=left.index();r.v[4]=right.index();r.v[6]=binary(*op);}
        Op::Extract{value,low,..}=>{r.v[1]=6;r.v[3]=value.index();r.v[6]=u32::from(*low);}
        Op::Extend{kind,value,..}=>{r.v[1]=7;r.v[3]=value.index();r.v[6]=if *kind==ir::Extend::Zero{1}else{2};}
        Op::Select{condition,yes,no}=>{r.v[1]=8;r.v[3]=condition.index();r.v[4]=yes.index();r.v[5]=no.index();}
        Op::Unary{op,value}=>{r.v[1]=9;r.v[3]=value.index();r.v[6]=if *op==ir::Unary::Not{1}else{2};}
        Op::Shift{op,value,amount}=>{r.v[1]=10;r.v[3]=value.index();r.v[6]=shift(*op);r.q[1]=u64::from(*amount);}
        Op::Concat{high,low}=>{r.v[1]=11;r.v[3]=high.index();r.v[4]=low.index();}
    }r
}
fn definition(id:usize,d:&s::Definition)->Record{
    let mut r=Record::new([id as u32,storage(d.storage),0,NONE,NONE,NONE,0,0],[0;3]);
    match &d.kind{
        s::Kind::Phi{block,inputs}=>{r.v[2]=1;r.v[3]=*block as u32;r.v[6]=inputs.len() as u32;}
        s::Kind::Write{row,value,slice,previous}=>{r.v[2]=2;r.v[3]=*row as u32;r.v[4]=value.index();r.v[5]=previous.map_or(NONE,|p|p.index() as u32);r.q=[slice.mask,slice.zeroed,0];}
        s::Kind::Opaque{row}=>{r.v[2]=3;r.v[3]=*row as u32;}
    }r
}
/// Modes: 1 rows, 2 definitions, 3 Phi inputs, 4 row bindings,
/// 5 original nodes, 6 simplified nodes, 7 rewrite map, 8 constant facts.
/// 1,2,8 are global; 3 owns a definition; 4..7 own a row.
/// Header: magic/version/architecture/stop/mode, pc, then twelve LE u32:
/// requested, consumed, rows, blocks, definitions, owner, start, total,
/// count, next (NONE at end), flags (bit0 open entries), reserved.
pub fn encode(arch:A,pc:u64,bytes:&[u8],mode:u8,owner:usize,start:usize,limit:usize)->Result<Vec<u8>,Error>{
    if !(1..=8).contains(&mode)||limit==0||limit>MAX_PAGE||start>s::MAX_DEFINITIONS||
        owner>s::MAX_DEFINITIONS||(matches!(mode,1|2|8)&&owner!=0){return Err(Error::Query)}
    let constants=if mode==8{Some(c::analyze(arch,pc,bytes,c::MAX_WORK).map_err(Error::Constant)?)}else{None};
    let separate=if constants.is_none(){Some(s::analyze(arch,pc,bytes).map_err(Error::Ssa)?)}else{None};
    let a=if let Some(c)=&constants{&c.ssa}else{separate.as_ref().ok_or(Error::Invariant)?};
    let rows=a.rows.len();let defs=a.definitions.len();
    if mode==3&&owner>=defs||matches!(mode,4..=7)&&owner>=rows{return Err(Error::Query)}
    let mut records=Vec::with_capacity(limit);
    let mut total=0usize;
    let mut emit=|r:Record|{
        if total>=start&&records.len()<limit{records.push(r);}
        total+=1;
    };
    match mode{
        1=>for (i,r) in a.rows.iter().enumerate(){
            let l=&a.lifted.rows[i];
            let coverage=match l.coverage{l::Coverage::GprOnly=>1,l::Coverage::NoEffect=>2,l::Coverage::Opaque=>3};
            let block=a.graph.analysis.block_for_row(i).ok_or(Error::Invariant)?;
            emit(Record::new([i as u32,block as u32,coverage,r.output.map_or(NONE,|x|x.index() as u32),
                l.arena.nodes().len() as u32,r.inputs.len() as u32,u32::from(r.barrier),0],[l.address,l.length as u64,0]));
        },
        2=>for (i,d) in a.definitions.iter().enumerate(){emit(definition(i,d));},
        3=>{
            let s::Kind::Phi{inputs,..}=&a.definitions[owner].kind else{return Err(Error::Query)};
            for (i,v) in inputs.iter().enumerate(){
                let (kind,block,value)=match *v{s::Incoming::External=>(0,NONE,NONE),
                    s::Incoming::Predecessor{block,value}=>(1,block as u32,value.index() as u32)};
                emit(Record::new([i as u32,kind,block,value,0,0,0,0],[0;3]));
            }
        },
        4=>for (i,b) in a.rows[owner].inputs.iter().enumerate(){
            emit(Record::new([i as u32,storage(b.slice.storage),b.version.index() as u32,0,0,0,0,0],
                [b.slice.mask,b.slice.zeroed,0]));
        },
        5=>for (i,n) in a.lifted.rows[owner].arena.nodes().iter().enumerate(){emit(node(i,n));},
        6|7=>{
            let result=simp::simplify(&a.lifted.rows[owner].arena,32,simp::MAX_WORK).map_err(Error::Simplify)?;
            if mode==6{for (i,n) in result.arena.nodes().iter().enumerate(){emit(node(i,n));}}
            else{for (i,m) in result.mapping.iter().enumerate(){
                emit(Record::new([i as u32,m.value.index(),rule(m.rule),u32::from(m.source.is_some()),0,0,0,0],[m.source.unwrap_or(0),0,0]));
            }}
        },
        8=>{
            let c=constants.as_ref().ok_or(Error::Invariant)?;
            if c.facts.len()!=defs{return Err(Error::Invariant)}
            for (i,f) in c.facts.iter().enumerate(){
                emit(Record::new([i as u32,storage(a.definitions[i].storage),0,0,0,0,0,0],[f.known,f.value,0]));
            }
        },
        _=>return Err(Error::Query),
    }
    if start>total{return Err(Error::Query)}
    let count=records.len();let end=start+count;
    if count!=limit.min(total-start){return Err(Error::Invariant)}
    let arch_code=match arch{A::X86=>1,A::X64=>2,A::A32=>3,A::Thumb=>4,A::A64=>5};
    let stop=match a.lifted.stop{l::Stop::Complete=>0,l::Stop::Unsupported=>1,l::Stop::Truncated=>2};
    let mut out=b"NDIR".to_vec();out.extend([1,arch_code,stop,mode]);out.extend(pc.to_le_bytes());
    for n in [bytes.len(),a.lifted.consumed,rows,a.blocks.len(),defs,owner,start,total,count,
        if end<total{end}else{NONE as usize},usize::from(a.open_entries),0]{
        out.extend(u32::try_from(n).map_err(|_|Error::Invariant)?.to_le_bytes());
    }
    for r in &records{r.write(&mut out);}
    if out.len()!=HEADER+count*RECORD||out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    Ok(out)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn u32at(b:&[u8],i:usize)->u32{u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
    fn u64at(b:&[u8],i:usize)->u64{u64::from_le_bytes(b[i..i+8].try_into().unwrap())}
    const CODE:&[u8]=&[0xb8,42,0,0,0,0x48,0x89,0xc1];
    #[test]fn pagination_and_header(){
        let p=encode(A::X64,0x1000,CODE,1,0,0,1).unwrap();
        assert_eq!(&p[..8],b"NDIR\x01\x02\x00\x01");
        assert_eq!(u64at(&p,8),0x1000);assert_eq!(u32at(&p,24),2);
        assert_eq!(u32at(&p,44),2);assert_eq!(u32at(&p,48),1);assert_eq!(u32at(&p,52),1);
        assert_eq!(p.len(),HEADER+RECORD);
        let q=encode(A::X64,0x1000,CODE,1,0,1,1).unwrap();
        assert_eq!(u32at(&q,52),NONE);assert_eq!(u32at(&q,HEADER),1);
    }
    #[test]fn node_literal_and_binding(){
        let p=encode(A::X64,0,CODE,5,0,0,128).unwrap();
        assert_eq!(u32at(&p,HEADER+4),2);assert_eq!(u32at(&p,HEADER+8),32);
        assert_eq!(p[HEADER+56],42);
        let b=encode(A::X64,0,CODE,4,1,0,128).unwrap();
        assert_eq!(u32at(&b,48),1);assert_eq!(u64at(&b,HEADER+32),u64::MAX);
    }
    #[test]fn ssa_fact_and_phi(){
        let p=encode(A::X64,0,CODE,1,0,0,128).unwrap();
        let id=u32at(&p,HEADER+12) as usize;
        let f=encode(A::X64,0,CODE,8,0,id,1).unwrap();
        assert_eq!(u64at(&f,HEADER+32),u64::MAX);assert_eq!(u64at(&f,HEADER+40),42);
        let phi=encode(A::X64,0,CODE,3,0,0,128).unwrap();
        assert_eq!(u32at(&phi,HEADER+4),0);assert_eq!(u32at(&phi,HEADER+12),NONE);
    }
    #[test]fn rewrite_map_and_invalid_queries(){
        let p=encode(A::X64,0,CODE,7,0,0,128).unwrap();
        assert_eq!(u32at(&p,48),1);assert_eq!(u32at(&p,HEADER+4),0);
        assert!(matches!(encode(A::X64,0,CODE,5,2,0,1),Err(Error::Query)));
        assert!(matches!(encode(A::X64,0,CODE,1,0,3,1),Err(Error::Query)));
        assert!(matches!(encode(A::X64,0,CODE,8,1,0,1),Err(Error::Query)));
        assert!(matches!(encode(A::X64,0,CODE,1,0,0,129),Err(Error::Query)));
    }
}
