//! Backward may-liveness of GPR bits over the bounded candidate CFG.
//! Every external/unresolved exit may observe the entire register domain.
//! Calls and opaque instructions may read every GPR. No ABI, memory,
//! flags, exception, side-effect or instruction-removal proof is implied.
use crate::{register_alias as a,register_access as access,control_flow_graph as g,control_transfer as f,instruction_route::Architecture as A,local_def_use as local};
use std::collections::VecDeque;
pub const MAX_WORK:usize=4_194_304;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Alias(a::Error),Flow(f::Error),Invariant,Budget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Live{pub storage:a::Storage,pub mask:u64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Row{pub before:Vec<Live>,pub after:Vec<Live>,pub opaque:bool}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Block{pub entry:Vec<Live>,pub exit:Vec<Live>,pub external_exit:bool}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub access:a::Analysis,pub graph:g::Graph,pub domain:Vec<a::Storage>,pub rows:Vec<Row>,pub blocks:Vec<Block>,pub work:usize}
type State=[u64;32];
fn domain(arch:A)->Vec<a::Storage>{
    use a::Storage as S;
    match arch{
        A::X86=>(0..8).map(S::X86).collect(),
        A::X64=>(0..16).map(S::X86).collect(),
        A::A32|A::Thumb=>(0..15).map(S::Arm32).collect(),
        A::A64=>(0..31).map(S::Arm64).chain(std::iter::once(S::Arm64Sp)).collect(),
    }
}
fn tick(work:&mut usize,n:usize)->Result<(),Error>{
    *work=work.checked_add(n).ok_or(Error::Budget)?;
    if *work>MAX_WORK{return Err(Error::Budget)}Ok(())
}
fn facts(domain:&[a::Storage],state:&State)->Vec<Live>{
    domain.iter().zip(state).filter_map(|(&storage,&mask)|(mask!=0).then_some(Live{storage,mask})).collect()
}
fn opaque(row:&a::Row,flow:&f::Row)->bool{
    row.coverage!=access::Coverage::KnownGpr||matches!(flow.transfer,f::Transfer::Call(_)|f::Transfer::Unknown)
}
fn transfer(state:&mut State,row:&a::Row,flow:&f::Row,domain:&[a::Storage],all:&State,full:u64,work:&mut usize)->Result<(),Error>{
    tick(work,1+row.accesses.len())?;
    if opaque(row,flow){*state=*all;return Ok(())}
    for v in &row.accesses{
        let i=domain.binary_search(&v.storage).map_err(|_|Error::Invariant)?;
        if (v.read|v.write|v.zeroed)&!full!=0||v.write&v.zeroed!=0||v.definite_write&!(v.write|v.zeroed)!=0{return Err(Error::Invariant)}
        state[i]=(state[i]&!v.definite_write)|v.read;
    }
    Ok(())
}
pub fn analyze(arch:A,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let access=a::analyze(arch,pc,input).map_err(Error::Alias)?;
    let graph=g::analyze(arch,pc,input).map_err(Error::Flow)?;
    let flow=&graph.analysis.page;
    if access.consumed!=flow.consumed||access.stop!=flow.stop||access.rows.len()!=flow.rows.len(){return Err(Error::Invariant)}
    for (r,f) in access.rows.iter().zip(&flow.rows){
        if (r.address,r.offset,r.length,r.predicate)!=(f.address,f.offset,f.length,f.predicate){return Err(Error::Invariant)}
    }
    let domain=domain(arch);let full=local::full_mask(arch);let mut all=[0;32];all[..domain.len()].fill(full);
    let n=graph.analysis.blocks.len();
    let mut preds=vec![Vec::new();n];let mut external=vec![false;n];
    for e in &graph.edges{
        if let g::Destination::Block(to)=e.destination{
            if e.kind==g::Kind::Call{external[e.from]=true;}else{preds[to].push(e.from);}
        }else{external[e.from]=true;}
    }
    let mut entries=vec![[0;32];n];let mut exits=entries.clone();
    let mut queue:VecDeque<_>=(0..n).rev().collect();let mut queued=vec![true;n];let mut work=0;
    while let Some(id)=queue.pop_front(){
        queued[id]=false;tick(&mut work,1)?;
        let mut out=if external[id]{all}else{[0;32]};
        for edge in graph.outgoing(id){
            if edge.kind==g::Kind::Call{continue}
            if let g::Destination::Block(to)=edge.destination{
                tick(&mut work,domain.len())?;
                for i in 0..domain.len(){out[i]|=entries[to][i];}
            }
        }
        exits[id]=out;let mut state=out;let block=&graph.analysis.blocks[id];
        for row in (block.first_row..block.first_row+block.row_count).rev(){
            transfer(&mut state,&access.rows[row],&flow.rows[row],&domain,&all,full,&mut work)?;
        }
        if entries[id]!=state{
            entries[id]=state;
            for &p in &preds[id]{if !queued[p]{queued[p]=true;queue.push_back(p);}}
        }
    }
    let mut rows=vec![Row{before:Vec::new(),after:Vec::new(),opaque:false};access.rows.len()];
    let mut blocks=Vec::with_capacity(n);
    for (id,block) in graph.analysis.blocks.iter().enumerate(){
        let mut state=exits[id];
        for row in (block.first_row..block.first_row+block.row_count).rev(){
            tick(&mut work,domain.len()*2)?;
            let after=facts(&domain,&state);
            transfer(&mut state,&access.rows[row],&flow.rows[row],&domain,&all,full,&mut work)?;
            rows[row]=Row{before:facts(&domain,&state),after,opaque:opaque(&access.rows[row],&flow.rows[row])};
        }
        if state!=entries[id]{return Err(Error::Invariant)}
        blocks.push(Block{entry:facts(&domain,&entries[id]),exit:facts(&domain,&exits[id]),external_exit:external[id]});
    }
    Ok(Analysis{access,graph,domain,rows,blocks,work})
}
