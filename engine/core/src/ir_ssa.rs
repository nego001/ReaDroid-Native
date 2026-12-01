//! Candidate-window GPR SSA. Stable definition IDs are allocated before
//! linking Phi inputs, so loop backedges never require recursive expansion.
//! This is not a complete CFG, dominance proof, machine state or decompiler.
use crate::{control_flow_graph as cfg,control_transfer as flow,
    instruction_route::Architecture as A,ir_lifter as lift,ir::ValueId,
    register_alias::{Storage,Slice}};
use std::collections::{BTreeMap,BTreeSet,VecDeque};
pub const MAX_DEFINITIONS:usize=262_144;
pub const MAX_PHI_INPUTS:usize=262_144;
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Id(u32);
impl Id{pub fn index(self)->usize{self.0 as usize} pub(crate) fn from_index(index:usize)->Option<Self>{(index<MAX_DEFINITIONS).then_some(Self(index as u32))}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Incoming{External,Predecessor{block:usize,value:Id}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Kind{
    Phi{block:usize,inputs:Vec<Incoming>},
    Write{row:usize,value:ValueId,slice:Slice,previous:Option<Id>},
    Opaque{row:usize},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Definition{pub storage:Storage,pub kind:Kind}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Binding{pub slice:Slice,pub version:Id}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Row{pub inputs:Vec<Binding>,pub output:Option<Id>,pub barrier:bool}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Block{pub entry:BTreeMap<Storage,Id>,pub exit:BTreeMap<Storage,Id>}
#[derive(Debug)]
pub struct Analysis{
    pub graph:cfg::Graph,pub lifted:lift::Page,pub definitions:Vec<Definition>,
    pub blocks:Vec<Block>,pub rows:Vec<Row>,
    /// Additional unknown entries were needed because some candidate edges
    /// or opaque sequential instructions could hide a transfer.
    pub open_entries:bool,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Flow(flow::Error),Lift(lift::Error),Invariant,Budget}
fn alloc(defs:&mut Vec<Definition>,storage:Storage,kind:Kind)->Result<Id,Error>{
    if defs.len()>=MAX_DEFINITIONS{return Err(Error::Budget)}
    let id=Id(defs.len() as u32);defs.push(Definition{storage,kind});Ok(id)
}
fn full(arch:A)->u64{match arch{A::X86|A::A32|A::Thumb=>0xffffffff,_=>u64::MAX}}
fn direct_jump(arch:A,flow:&flow::Row)->bool{
    // Thumb has unverified IT state. The other decoders' direct non-link
    // branches do not write GPRs. No claim about flags or reachability.
    arch!=A::Thumb&&matches!(flow.transfer,flow::Transfer::Jump(flow::Target::Address(_)))
}
pub fn analyze(arch:A,pc:u64,bytes:&[u8])->Result<Analysis,Error>{
    let graph=cfg::analyze(arch,pc,bytes).map_err(Error::Flow)?;
    let lifted=lift::lift(arch,pc,bytes,None).map_err(Error::Lift)?;
    let frows=&graph.analysis.page.rows;
    if lifted.consumed!=graph.analysis.page.consumed||lifted.rows.len()!=frows.len(){return Err(Error::Invariant)}
    let mut storage=BTreeSet::new();
    let mut open_entries=false;
    for (l,f) in lifted.rows.iter().zip(frows){
        if l.address!=f.address||l.length!=f.length{return Err(Error::Invariant)}
        for s in &l.inputs{storage.insert(s.storage);}
        if let Some(w)=l.write{storage.insert(w.slice.storage);}
        if l.coverage==lift::Coverage::Opaque&&matches!(f.transfer,flow::Transfer::Sequential|flow::Transfer::Unknown){
            open_entries=true;
        }
    }
    let n=graph.analysis.blocks.len();
    let mut predecessors=vec![BTreeSet::new();n];
    let mut successors=vec![BTreeSet::new();n];
    for edge in &graph.edges{
        if edge.from>=n{return Err(Error::Invariant)}
        match edge.destination{
            cfg::Destination::Block(to)=>{
                if to>=n{return Err(Error::Invariant)}
                predecessors[to].insert(edge.from);successors[edge.from].insert(to);
            },
            cfg::Destination::Indirect|cfg::Destination::Unknown|cfg::Destination::Undecoded(_)|
            cfg::Destination::InteriorInstruction(_)|cfg::Destination::Overflow=>open_entries=true,
            _=>{},
        }
    }
    let mut reachable=vec![false;n];let mut todo=VecDeque::new();
    if n>0{reachable[0]=true;todo.push_back(0);}
    while let Some(b)=todo.pop_front(){for &to in &successors[b]{if !reachable[to]{reachable[to]=true;todo.push_back(to);}}}
    let mut definitions=Vec::new();
    let mut blocks=Vec::with_capacity(n);
    let mut rows=Vec::with_capacity(frows.len());
    // Allocate each block entry before building any outgoing state.
    for b in 0..n{
        let mut entry=BTreeMap::new();
        for &s in &storage{entry.insert(s,alloc(&mut definitions,s,Kind::Phi{block:b,inputs:Vec::new()})?);}
        blocks.push(Block{entry,exit:BTreeMap::new()});
    }
    for (b,block) in graph.analysis.blocks.iter().enumerate(){
        let mut current=blocks[b].entry.clone();
        if block.first_row!=rows.len(){return Err(Error::Invariant)}
        for row in block.first_row..block.first_row+block.row_count{
            let l=lifted.rows.get(row).ok_or(Error::Invariant)?;
            let f=frows.get(row).ok_or(Error::Invariant)?;
            let mut bindings=Vec::new();let mut output=None;
            let barrier=l.coverage==lift::Coverage::Opaque&&!direct_jump(arch,f);
            if barrier{
                for &s in &storage{current.insert(s,alloc(&mut definitions,s,Kind::Opaque{row})?);}
            }else{
                for &slice in &l.inputs{
                    let version=*current.get(&slice.storage).ok_or(Error::Invariant)?;
                    bindings.push(Binding{slice,version});
                }
                if let Some(w)=l.write{
                    let s=w.slice;
                    if s.mask==0||s.mask&s.zeroed!=0||s.affected()&!full(arch)!=0{return Err(Error::Invariant)}
                    let previous=if s.affected()==full(arch){None}else{Some(*current.get(&s.storage).ok_or(Error::Invariant)?)};
                    let id=alloc(&mut definitions,s.storage,Kind::Write{row,value:w.value,slice:s,previous})?;
                    current.insert(s.storage,id);output=Some(id);
                }
            }
            rows.push(Row{inputs:bindings,output,barrier});
        }
        blocks[b].exit=current;
    }
    if rows.len()!=frows.len(){return Err(Error::Invariant)}
    let mut total=0usize;
    for b in 0..n{
        let external=open_entries||b==0||!reachable[b]||predecessors[b].is_empty();
        for (&s,&id) in &blocks[b].entry{
            let mut inputs=Vec::new();
            if external{inputs.push(Incoming::External);}
            for &p in &predecessors[b]{
                inputs.push(Incoming::Predecessor{block:p,value:*blocks[p].exit.get(&s).ok_or(Error::Invariant)?});
            }
            total=total.checked_add(inputs.len()).ok_or(Error::Budget)?;
            if total>MAX_PHI_INPUTS{return Err(Error::Budget)}
            definitions[id.index()].kind=Kind::Phi{block:b,inputs};
        }
    }
    Ok(Analysis{graph,lifted,definitions,blocks,rows,open_entries})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn def(a:&Analysis,id:Id)->&Kind{&a.definitions[id.index()].kind}
    #[test]fn partial_write_preserves_prior_version(){
        let a=analyze(A::X64,0,&[0xb8,1,0,0,0,0xb4,2,0x48,0x89,0xc1]).unwrap();
        let first=a.rows[0].output.unwrap();let second=a.rows[1].output.unwrap();
        assert!(matches!(def(&a,first),Kind::Write{previous:None,..}));
        assert!(matches!(def(&a,second),Kind::Write{previous:Some(p),slice,..} if *p==first&&slice.mask==0xff00));
        assert_eq!(a.rows[2].inputs[0].version,second);
    }
    #[test]fn diamond_phi_links_distinct_predecessors(){
        let a=analyze(A::X64,0,&[0x74,7,0xb8,1,0,0,0,0xeb,5,0xb8,2,0,0,0,0x89,0xc1]).unwrap();
        let b=a.graph.analysis.block_at(14).unwrap();
        let phi=a.blocks[b].entry[&Storage::X86(0)];
        let Kind::Phi{inputs,..}=def(&a,phi) else{panic!("expected phi")};
        assert_eq!(inputs.len(),2);assert!(!inputs.contains(&Incoming::External));
        let versions:BTreeSet<_>=inputs.iter().filter_map(|x|match x{Incoming::Predecessor{value,..}=>Some(*value),_=>None}).collect();
        assert_eq!(versions.len(),2);
        assert_eq!(a.rows.last().unwrap().inputs[0].version,phi);
    }
    #[test]fn loop_backedge_is_finite(){
        let a=analyze(A::X64,0,&[0xb8,1,0,0,0,0x89,0xc1,0x75,0xfc]).unwrap();
        let b=a.graph.analysis.block_at(5).unwrap();let phi=a.blocks[b].entry[&Storage::X86(0)];
        let Kind::Phi{inputs,..}=def(&a,phi) else{panic!("expected phi")};
        assert!(inputs.contains(&Incoming::Predecessor{block:b,value:phi}));
        assert_eq!(inputs.len(),2);
    }
    #[test]fn opaque_effect_invalidates_registers(){
        let a=analyze(A::X64,0,&[0xb8,1,0,0,0,0x01,0xd8,0x89,0xc1]).unwrap();
        assert!(a.open_entries&&a.rows[1].barrier);
        assert!(matches!(def(&a,a.rows[2].inputs[0].version),Kind::Opaque{row:1}));
    }
    #[test]fn disconnected_cycle_has_external_entry(){
        let a=analyze(A::X64,0,&[0xeb,7,0xb8,1,0,0,0,0xeb,0xf9,0x89,0xc1]).unwrap();
        let b=a.graph.analysis.block_at(2).unwrap();
        let phi=a.blocks[b].entry[&Storage::X86(0)];
        assert!(matches!(def(&a,phi),Kind::Phi{inputs,..} if inputs.contains(&Incoming::External)));
    }
    #[test]fn no_registers_no_definitions(){
        let a=analyze(A::X64,0,&[0x90]).unwrap();
        assert!(a.definitions.is_empty());assert_eq!(a.rows.len(),1);
    }
}
