//! Conservative local control-flow region candidates, not recovered source.
//! Predicates remain architecture-specific evidence, never Boolean formulas.
//! Calls, unknown entries and unsupported destinations are not structured.
use crate::{decompiler_expression as ex,instruction_route::Architecture,control_flow_graph::{Destination,Kind,Edge},control_transfer::Predicate};
use std::collections::BTreeSet;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Expressions(ex::Error),Invariant,Budget}
pub const MAX_EDGES:usize=16384;
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Region{
    Diamond{head:usize,taken:usize,fallthrough:usize,join:usize,predicate:Predicate},
    SelfLoop{head:usize,exit:usize,predicate:Predicate,repeat_on_taken:bool},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Block{
    pub id:usize,pub address:u64,pub first_row:usize,pub row_count:usize,
    pub outgoing:Vec<Edge>,pub incoming:Vec<usize>,
}
#[derive(Debug)]
pub struct Program{pub expressions:ex::Program,pub blocks:Vec<Block>,pub regions:Vec<Region>}
fn conditional(edges:&[Edge])->Option<(usize,usize,Predicate)>{
    if edges.len()!=2{return None}
    let t=edges.iter().find(|e|e.kind==Kind::Jump)?;
    let f=edges.iter().find(|e|e.kind==Kind::PredicateFalse)?;
    if t.predicate!=f.predicate||!matches!(t.predicate,Predicate::Condition(_)|Predicate::RegisterTest){return None}
    let (Destination::Block(a),Destination::Block(b))=(t.destination,f.destination) else{return None};
    if a==b{return None}
    Some((a,b,t.predicate))
}
fn successor(block:&Block)->Option<usize>{
    let [e]=block.outgoing.as_slice() else{return None};
    if !matches!(e.kind,Kind::Jump|Kind::Sequential)||e.predicate!=Predicate::Unconditional{return None}
    match e.destination{Destination::Block(n)=>Some(n),_=>None}
}
pub fn structure(arch:Architecture,pc:u64,bytes:&[u8])->Result<Program,Error>{
    let expressions=ex::reconstruct(arch,pc,bytes).map_err(Error::Expressions)?;
    let evidence=&expressions.original.evidence;
    let g=&evidence.graph;
    if g.edges.len()>MAX_EDGES{return Err(Error::Budget)}
    let mut incoming=vec![BTreeSet::new();g.analysis.blocks.len()];
    for e in &g.edges{
        if e.from>=incoming.len(){return Err(Error::Invariant)}
        if let Destination::Block(to)=e.destination{incoming.get_mut(to).ok_or(Error::Invariant)?.insert(e.from);}
    }
    let blocks:Vec<_>=g.analysis.blocks.iter().enumerate().map(|(id,b)|Block{
        id,address:b.address,first_row:b.first_row,row_count:b.row_count,
        outgoing:g.outgoing(id).to_vec(),incoming:incoming[id].iter().copied().collect(),
    }).collect();
    let mut regions=Vec::new();
    // Unknown entry edges invalidate local single-entry claims. Also reject
    // candidate regions in a window containing a call/possible return.
    if !evidence.open_entries&&!g.edges.iter().any(|e|matches!(e.kind,Kind::Call|Kind::PossibleReturn)){
        let mut claimed=BTreeSet::new();
        for h in &blocks{
            let Some((t,f,predicate))=conditional(&h.outgoing) else{continue};
            if h.id==t||h.id==f{
                let exit=if h.id==t{f}else{t};
                if claimed.contains(&h.id)||exit<=h.id{continue}
                // Only a self-backedge plus at most one distinct entry.
                if h.incoming.iter().filter(|&&i|i!=h.id).count()>1{continue}
                if h.incoming.iter().any(|&i|i>h.id){continue}
                if h.id!=0&&h.incoming.iter().all(|&i|i==h.id){continue}
                regions.push(Region::SelfLoop{head:h.id,exit,predicate,repeat_on_taken:h.id==t});
                claimed.insert(h.id);continue
            }
            if t<=h.id||f<=h.id{continue}
            let (tb,fb)=(&blocks[t],&blocks[f]);
            if tb.incoming.as_slice()!=[h.id]||fb.incoming.as_slice()!=[h.id]{continue}
            let (Some(j),Some(k))=(successor(tb),successor(fb))else{continue};
            if j!=k||j<=t||j<=f{continue}
            // Require a closed, two-predecessor join inside the window.
            let mut expected=vec![t,f];expected.sort_unstable();
            if blocks[j].incoming!=expected{continue}
            if [h.id,t,f].iter().any(|i|claimed.contains(i)){continue}
            regions.push(Region::Diamond{head:h.id,taken:t,fallthrough:f,join:j,predicate});
            claimed.extend([h.id,t,f]);
        }
    }
    Ok(Program{expressions,blocks,regions})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn diamond_keeps_exact_edge_direction(){
        let p=structure(Architecture::X64,0x1000,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1]).unwrap();
        assert_eq!(p.regions,vec![Region::Diamond{head:0,taken:2,fallthrough:1,join:3,predicate:Predicate::Condition(4)}]);
        assert_eq!(p.blocks[3].address,0x100e);
    }
    #[test]fn self_loop_retains_predicate_and_exit(){
        let p=structure(Architecture::X64,0,&[0x90,0x75,0xfd,0x90]).unwrap();
        assert_eq!(p.regions,vec![Region::SelfLoop{head:0,exit:1,predicate:Predicate::Condition(5),repeat_on_taken:true}]);
    }
    #[test]fn outside_target_is_not_a_region(){
        let p=structure(Architecture::X64,0,&[0x74,0x7f,0x90]).unwrap();
        assert!(p.regions.is_empty());
        assert!(p.blocks[0].outgoing.iter().any(|e|matches!(e.destination,Destination::OutsideWindow(_))));
    }
    #[test]fn unknown_entry_disables_structuring(){
        let p=structure(Architecture::X64,0,&[0x01,0xd8,0x90,0x75,0xfd,0x90]).unwrap();
        assert!(p.expressions.original.open_entries);assert!(p.regions.is_empty());
    }
    #[test]fn call_does_not_become_conditional(){
        let p=structure(Architecture::X64,0,&[0xe8,1,0,0,0,0x90,0xc3]).unwrap();
        assert!(p.regions.is_empty());
        assert!(p.blocks[0].outgoing.iter().any(|e|e.kind==Kind::PossibleReturn));
    }
    #[test]fn thumb_unverified_does_not_become_loop(){
        let p=structure(Architecture::Thumb,0,&[0xfe,0xe7,0,0xbf]).unwrap();
        assert!(p.regions.is_empty());
    }
    #[test]fn linear_window_stays_linear(){
        let p=structure(Architecture::X64,0,&[0xb8,42,0,0,0,0x48,0x89,0xc1]).unwrap();
        assert_eq!(p.blocks.len(),1);assert!(p.regions.is_empty());
    }
    #[test]fn truncated_prefix_is_preserved(){
        let p=structure(Architecture::X64,0,&[0x90,0xb8,1]).unwrap();
        assert_eq!(p.expressions.original.consumed,1);
        assert!(p.regions.is_empty());
    }
}
