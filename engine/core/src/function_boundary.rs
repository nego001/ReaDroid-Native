//! Bounded intraprocedural candidate membership over the local control-flow graph.
//! Calls are not followed; their possible continuations remain hypothetical.
//! Other candidate entries are barriers, not proven tail calls. Shared blocks
//! are retained explicitly. No contiguous extent or unique ownership is assumed.
use crate::{function_entry as e,basic_blocks as b,control_flow_graph as g,control_transfer as f,instruction_route as route};
pub const MAX_MEMBERSHIPS:usize=65536;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Entry(e::Error),Graph(f::Error),Invariant,MembershipBudget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Frontier{OtherEntry(usize),UnknownBlock(usize),Exit(g::Destination)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Boundary{pub from:usize,pub kind:g::Kind,pub predicate:f::Predicate,pub frontier:Frontier}
#[derive(Debug,PartialEq,Eq)]
pub struct Function{
    pub entry:usize,pub blocks:Vec<usize>,pub boundaries:Vec<Boundary>,
    pub possible_call_continuation:bool,pub bytes:usize,pub rows:usize,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{
    pub graph:g::Graph,pub candidates:Vec<e::Candidate>,pub rejected:Vec<e::Rejected>,
    pub functions:Vec<Function>,pub owners:Vec<Vec<usize>>,pub memberships:usize,
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8],seeds:&[u64])->Result<Analysis,Error>{
    let e::Analysis{page,candidates,rejected,..}=e::analyze(architecture,pc,input,seeds).map_err(Error::Entry)?;
    let leaders:Vec<_>=candidates.iter().map(|c|c.row).collect();
    let graph=g::from_analysis(b::partition(page,&leaders).map_err(Error::Graph)?,pc,input.len()).map_err(Error::Graph)?;
    let n=graph.analysis.blocks.len();
    let mut entries=vec![None;n];
    let mut entry_blocks=Vec::with_capacity(candidates.len());
    for (i,c) in candidates.iter().enumerate(){
        let block=graph.analysis.block_at(c.address).ok_or(Error::Invariant)?;
        if entries[block].replace(i).is_some(){return Err(Error::Invariant)}
        entry_blocks.push(block);
    }
    let mut owners=vec![Vec::new();n];let mut functions=Vec::new();let mut memberships=0;
    // Reuse the mark array; stamp is nonzero and unique per candidate.
    let mut marks=vec![0usize;n];
    for (id,&entry) in entry_blocks.iter().enumerate(){
        let stamp=id+1;let mut stack=vec![entry];marks[entry]=stamp;
        let mut blocks=Vec::new();let mut boundaries=Vec::new();
        let mut possible_call_continuation=false;let mut bytes=0;let mut rows=0;
        while let Some(block)=stack.pop(){
            if memberships==MAX_MEMBERSHIPS{return Err(Error::MembershipBudget)}
            memberships+=1;owners[block].push(id);blocks.push(block);
            let current=&graph.analysis.blocks[block];bytes+=current.length;rows+=current.row_count;
            for edge in graph.outgoing(block){
                if edge.kind==g::Kind::Call{continue}
                if edge.kind==g::Kind::PossibleReturn{possible_call_continuation=true;}
                let frontier=match edge.destination{
                    g::Destination::Block(target)=>{
                        if let Some(other)=entries[target].filter(|&other|other!=id){Some(Frontier::OtherEntry(other))}
                        else if matches!(graph.analysis.blocks[target].end,b::End::Transfer(f::Transfer::Unknown,_)){Some(Frontier::UnknownBlock(target))}
                        else{if marks[target]!=stamp{marks[target]=stamp;stack.push(target);}None}
                    },
                    dest=>Some(Frontier::Exit(dest)),
                };
                if let Some(frontier)=frontier{boundaries.push(Boundary{from:block,kind:edge.kind,predicate:edge.predicate,frontier});}
            }
        }
        blocks.sort_unstable();boundaries.sort_by_key(|v|v.from);
        functions.push(Function{entry,blocks,boundaries,possible_call_continuation,bytes,rows});
    }
    Ok(Analysis{graph,candidates,rejected,functions,owners,memberships})
}
