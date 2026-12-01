//! Conservative bit-level constant propagation over candidate-window SSA.
//! Starts with all bits unknown and only adds facts justified by all incoming
//! edges. No optimistic loop assumptions, branch pruning, execution or memory.
use crate::{instruction_route::Architecture as A,ir::{self,Width},ir_eval as eval,
    ir_ssa::{self as s,Id,Incoming,Kind},register_alias::Slice};
use std::collections::{BTreeMap,VecDeque};
pub const MAX_WORK:u64=16_777_216;
#[derive(Debug,Clone,Copy,Default,PartialEq,Eq)]
pub struct Fact{pub known:u64,pub value:u64}
impl Fact{
    pub fn constant(self,mask:u64)->Option<u64>{
        if mask!=0&&self.known&mask==mask{Some(self.value&mask)}else{None}
    }
    fn common(self,other:Self)->Self{
        let known=self.known&other.known&!(self.value^other.value);
        Self{known,value:self.value&known}
    }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Ssa(s::Error),Eval(eval::Error),Ir(ir::Error),Invariant,Budget}
#[derive(Debug)]
pub struct Analysis{pub ssa:s::Analysis,pub facts:Vec<Fact>,pub visits:u64}
impl Analysis{
    pub fn fact(&self,id:Id)->Option<Fact>{self.facts.get(id.index()).copied()}
}
fn full(arch:A)->u64{match arch{A::X86|A::A32|A::Thumb=>0xffff_ffff,_=>u64::MAX}}
fn charge(work:&mut u64,n:u64)->Result<(),Error>{*work=work.checked_sub(n).ok_or(Error::Budget)?;Ok(())}
fn fact(facts:&[Fact],id:Id)->Result<Fact,Error>{facts.get(id.index()).copied().ok_or(Error::Invariant)}
fn mask_width(slice:Slice,full:u64)->Result<(u16,u32),Error>{
    if slice.mask==0||slice.mask&!full!=0||slice.zeroed&!full!=0||slice.mask&slice.zeroed!=0{return Err(Error::Invariant)}
    let shift=slice.mask.trailing_zeros();
    let width=slice.mask.count_ones();
    let low=if width==64{u64::MAX}else{(1u64<<width)-1};
    if (low<<shift)!=slice.mask{return Err(Error::Invariant)}
    Ok((width as u16,shift))
}
fn calc(a:&s::Analysis,facts:&[Fact],i:usize,full:u64,work:&mut u64)->Result<Fact,Error>{
    charge(work,1)?;
    let d=a.definitions.get(i).ok_or(Error::Invariant)?;
    match &d.kind{
        Kind::Opaque{..}=>Ok(Fact::default()),
        Kind::Phi{inputs,..}=>{
            charge(work,inputs.len() as u64)?;
            let mut result:Option<Fact>=None;
            for entry in inputs{
                let f=match *entry{
                    Incoming::External=>Fact::default(),
                    Incoming::Predecessor{value,..}=>fact(facts,value)?,
                };
                result=Some(match result{None=>f,Some(r)=>r.common(f)});
            }
            Ok(result.unwrap_or_default())
        },
        Kind::Write{row,value,slice,previous}=>{
            let (width,shift)=mask_width(*slice,full)?;
            let r=a.rows.get(*row).ok_or(Error::Invariant)?;
            let l=a.lifted.rows.get(*row).ok_or(Error::Invariant)?;
            if r.output.map(Id::index)!=Some(i)||r.barrier||l.inputs.len()!=r.inputs.len(){return Err(Error::Invariant)}
            let old=match previous{Some(p)=>fact(facts,*p)?,None=>Fact::default()};
            let preserve=full&!slice.affected();
            let mut result=Fact{known:(old.known&preserve)|slice.zeroed,value:old.value&preserve};
            let mut inputs=BTreeMap::new();
            charge(work,r.inputs.len() as u64)?;
            for (slot,b) in r.inputs.iter().enumerate(){
                if l.inputs[slot]!=b.slice{return Err(Error::Invariant)}
                let (n,offset)=mask_width(b.slice,full)?;
                let f=fact(facts,b.version)?;
                if let Some(v)=f.constant(b.slice.mask){
                    let w=Width::new(n).map_err(Error::Ir)?;
                    let bytes=(v>>offset).to_le_bytes()[..usize::from(n).div_ceil(8)].to_vec();
                    inputs.insert(slot as u32,eval::Value::Bits(eval::Bits::new(w,bytes).map_err(Error::Eval)?));
                }
            }
            let cost=l.arena.nodes().iter().map(|n|if matches!(&n.op,ir::Op::Binary{op:ir::Binary::Mul,..}){4097u64}else{513u64}).sum::<u64>();
            charge(work,cost)?;
            let vals=eval::evaluate(&l.arena,&inputs,cost).map_err(Error::Eval)?;
            match vals.get(value.index() as usize).ok_or(Error::Invariant)?{
                eval::Value::Bits(b)=>{
                    if b.width().bits()!=width{return Err(Error::Invariant)}
                    let mut bytes=[0u8;8];bytes[..b.bytes().len()].copy_from_slice(b.bytes());
                    result.known|=slice.mask;
                    result.value|=(u64::from_le_bytes(bytes)<<shift)&slice.mask;
                },
                eval::Value::Unknown(ir::Type::Bits(w)) if w.bits()==width=>{},
                _=>return Err(Error::Invariant),
            }
            Ok(result)
        },
    }
}
/// Dependency worklist. Every successful refinement adds at least one known
/// bit. A loop with an unproven incoming value may remain unknown deliberately.
/// On budget exhaustion no partial results are returned.
pub fn analyze(arch:A,pc:u64,bytes:&[u8],mut work:u64)->Result<Analysis,Error>{
    if work>MAX_WORK{return Err(Error::Budget)}
    let a=s::analyze(arch,pc,bytes).map_err(Error::Ssa)?;
    let n=a.definitions.len();
    charge(&mut work,n as u64)?;
    let mut users=vec![Vec::<usize>::new();n];
    for (i,d) in a.definitions.iter().enumerate(){
        let mut link=|id:Id|->Result<(),Error>{
            charge(&mut work,1)?;
            users.get_mut(id.index()).ok_or(Error::Invariant)?.push(i);Ok(())
        };
        match &d.kind{
            Kind::Phi{inputs,..}=>for x in inputs{if let Incoming::Predecessor{value,..}=*x{link(value)?;}},
            Kind::Write{row,previous,..}=>{
                if let Some(p)=previous{link(*p)?;}
                for b in &a.rows.get(*row).ok_or(Error::Invariant)?.inputs{link(b.version)?;}
            },
            Kind::Opaque{..}=>{},
        }
    }
    let mut facts=vec![Fact::default();n];
    let mut queue:VecDeque<usize>=(0..n).collect();
    let mut queued=vec![true;n];let mut visits=0u64;
    let mask=full(arch);
    while let Some(i)=queue.pop_front(){
        queued[i]=false;visits+=1;
        let next=calc(&a,&facts,i,mask,&mut work)?;
        let old=facts[i];
        if next.known&!mask!=0||next.value&!next.known!=0||old.known&!next.known!=0||
            (old.value^next.value)&old.known!=0{return Err(Error::Invariant)}
        if next==old{continue}
        facts[i]=next;
        charge(&mut work,users[i].len() as u64)?;
        for &u in &users[i]{if !queued[u]{queued[u]=true;queue.push_back(u);}}
    }
    Ok(Analysis{ssa:a,facts,visits})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn run(arch:A,bytes:&[u8])->Analysis{analyze(arch,0,bytes,MAX_WORK).unwrap()}
    fn out(a:&Analysis,row:usize)->Fact{a.fact(a.ssa.rows[row].output.unwrap()).unwrap()}
    #[test]fn partial_bytes_and_full_read(){
        let a=run(A::X64,&[0xb0,0x34,0xb4,0x12,0x66,0x89,0xc1]);
        assert_eq!(out(&a,0),Fact{known:0xff,value:0x34});
        assert_eq!(out(&a,1),Fact{known:0xffff,value:0x1234});
        assert_eq!(out(&a,2),Fact{known:0xffff,value:0x1234});
        assert_eq!(out(&a,2).constant(u64::MAX),None);
    }
    #[test]fn zero_extension_and_copy(){
        let a=run(A::X64,&[0xb8,0x78,0x56,0x34,0x12,0x48,0x89,0xc1]);
        assert_eq!(out(&a,1).constant(u64::MAX),Some(0x12345678));
    }
    #[test]fn phi_agreement_and_disagreement(){
        for second in [10,11]{
            let a=run(A::X64,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,second,0,0,0,0x48,0x89,0xc1]);
            let r=a.ssa.rows.len()-1;
            let binding=a.ssa.rows[r].inputs[0];
            let f=a.fact(binding.version).unwrap();
            if second==10{assert_eq!(out(&a,r).constant(u64::MAX),Some(10));}
            else{assert_eq!(f.known,u64::MAX-1);assert_eq!(f.value,10);assert_eq!(out(&a,r).constant(u64::MAX),None);}
        }
    }
    #[test]fn opaque_barrier_is_not_zero(){
        let a=run(A::X64,&[0xb8,1,0,0,0,0x01,0xd8,0x48,0x89,0xc1]);
        assert_eq!(out(&a,2),Fact::default());
    }
    #[test]fn real_arm_arithmetic(){
        let a=run(A::A32,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]);
        assert_eq!(out(&a,1).constant(0xffff_ffff),Some(30));
    }
    #[test]fn loop_does_not_invent_invariant(){
        let a=run(A::X64,&[0xb8,1,0,0,0,0x89,0xc1,0x75,0xfc]);
        assert_eq!(out(&a,1).constant(0xffff_ffff),None);
    }
    #[test]fn budget_fails_closed(){
        assert!(matches!(analyze(A::X64,0,&[0xb8,1,0,0,0],1),Err(Error::Budget)));
        assert!(matches!(analyze(A::X64,0,&[0x90],MAX_WORK+1),Err(Error::Budget)));
    }
}
