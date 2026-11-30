//! Local candidate function entries, not recovered function identities.
//! Explicit seeds are caller-supplied evidence, not verified symbols.
//! No recursive decoding, prologue heuristics, implicit window-entry seed,
//! or inference from jumps, register values or data references.
use crate::{control_transfer as f,instruction_route as route};
pub const MAX_SEEDS:usize=128;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Decode(f::Error),SeedLimit}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Evidence{ExplicitSeed{index:usize},CallSite{row:usize,predicate:f::Predicate}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Rejection{OutsideWindow,UndecodedTail,InteriorInstruction,UnknownInstruction,Indirect,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Rejected{pub evidence:Evidence,pub target:f::Target,pub reason:Rejection}
#[derive(Debug,PartialEq,Eq)]
pub struct Candidate{pub address:u64,pub row:usize,pub offset:usize,pub evidence:Vec<Evidence>}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub page:f::Page,pub pc:u64,pub requested:usize,pub candidates:Vec<Candidate>,pub rejected:Vec<Rejected>}
impl Analysis{
    pub fn candidate_at(&self,address:u64)->Option<&Candidate>{
        self.candidates.binary_search_by_key(&address,|c|c.address).ok().map(|i|&self.candidates[i])
    }
}
fn resolve(page:&f::Page,pc:u64,requested:usize,target:f::Target)->Result<usize,Rejection>{
    let a=match target{f::Target::Address(a)=>a,f::Target::Indirect=>return Err(Rejection::Indirect),f::Target::Overflow=>return Err(Rejection::Overflow)};
    let off=a.checked_sub(pc).ok_or(Rejection::OutsideWindow)?;
    if off>=requested as u64{return Err(Rejection::OutsideWindow)}
    if off>=page.consumed as u64{return Err(Rejection::UndecodedTail)}
    let i=page.rows.binary_search_by_key(&a,|r|r.address).map_err(|_|Rejection::InteriorInstruction)?;
    if page.rows[i].transfer==f::Transfer::Unknown{return Err(Rejection::UnknownInstruction)}
    Ok(i)
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8],seeds:&[u64])->Result<Analysis,Error>{
    if seeds.len()>MAX_SEEDS{return Err(Error::SeedLimit)}
    let page=f::decode(architecture,pc,input).map_err(Error::Decode)?;
    let mut accepted:Vec<Vec<Evidence>>=(0..page.rows.len()).map(|_|Vec::new()).collect();
    let mut rejected=Vec::new();
    let mut record=|target,evidence|match resolve(&page,pc,input.len(),target){
        Ok(row)=>accepted[row].push(evidence),
        Err(reason)=>rejected.push(Rejected{evidence,target,reason}),
    };
    for (index,&address) in seeds.iter().enumerate(){record(f::Target::Address(address),Evidence::ExplicitSeed{index});}
    for (row,r) in page.rows.iter().enumerate(){
        if let f::Transfer::Call(target)=r.transfer{record(target,Evidence::CallSite{row,predicate:r.predicate});}
    }
    let candidates=accepted.into_iter().enumerate().filter_map(|(row,evidence)|{
        if evidence.is_empty(){return None}
        let r=page.rows[row];
        Some(Candidate{address:r.address,row,offset:r.offset,evidence})
    }).collect();
    Ok(Analysis{page,pc,requested:input.len(),candidates,rejected})
}
