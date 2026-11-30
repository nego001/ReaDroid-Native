//! Candidate call graph over bounded local function membership.
//! Unowned and shared call sites retain their ownership ambiguity.
//! SCCs describe possible cycles in the candidate graph, not runtime recursion.
use crate::{function_boundary as b,function_entry as e,control_transfer as f,instruction_route as route};
pub const MAX_LINKS:usize=b::MAX_MEMBERSHIPS;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Boundary(b::Error),Invariant,LinkBudget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Destination{Candidate(usize),Rejected{target:f::Target,reason:e::Rejection}}
#[derive(Debug,PartialEq,Eq)]
pub struct Site{pub row:usize,pub address:u64,pub block:usize,pub owners:Vec<usize>,pub destination:Destination,pub predicate:f::Predicate}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Link{pub from:usize,pub to:usize,pub site:usize}
#[derive(Debug,PartialEq,Eq)]
pub struct Component{pub functions:Vec<usize>,pub cyclic:bool}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{
    pub boundary:b::Analysis,pub sites:Vec<Site>,pub links:Vec<Link>,
    pub components:Vec<Component>,pub component_of:Vec<usize>,
}
impl Analysis{
    pub fn outgoing(&self,id:usize)->&[Link]{
        let lo=self.links.partition_point(|l|l.from<id);
        let hi=self.links.partition_point(|l|l.from<=id);
        &self.links[lo..hi]
    }
}
// Iterative Kosaraju avoids unbounded recursion on adversarial graphs.
fn components(n:usize,links:&[Link])->(Vec<Component>,Vec<usize>){
    let mut adj=vec![Vec::new();n];let mut reverse=vec![Vec::new();n];
    let mut self_loop=vec![false;n];
    for l in links{adj[l.from].push(l.to);reverse[l.to].push(l.from);if l.from==l.to{self_loop[l.from]=true;}}
    let mut visited=vec![false;n];let mut order=Vec::with_capacity(n);
    for root in 0..n{
        if visited[root]{continue}
        visited[root]=true;let mut stack=vec![(root,0usize)];
        while let Some((node,next))=stack.last_mut(){
            if *next<adj[*node].len(){
                let to=adj[*node][*next];*next+=1;
                if !visited[to]{visited[to]=true;stack.push((to,0));}
            }else{let (done,_)=stack.pop().unwrap();order.push(done);}
        }
    }
    visited.fill(false);let mut result=Vec::new();
    for root in order.into_iter().rev(){
        if visited[root]{continue}
        let mut stack=vec![root];visited[root]=true;let mut functions=Vec::new();
        while let Some(node)=stack.pop(){
            functions.push(node);
            for &to in &reverse[node]{if !visited[to]{visited[to]=true;stack.push(to);}}
        }
        functions.sort_unstable();
        let cyclic=functions.len()>1||self_loop[functions[0]];
        result.push(Component{functions,cyclic});
    }
    result.sort_unstable_by_key(|c|c.functions[0]);
    let mut component_of=vec![0;n];
    for (i,c) in result.iter().enumerate(){for &id in &c.functions{component_of[id]=i;}}
    (result,component_of)
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8],seeds:&[u64])->Result<Analysis,Error>{
    let boundary=b::analyze(architecture,pc,input,seeds).map_err(Error::Boundary)?;
    let rows=&boundary.graph.analysis.page.rows;
    let mut accepted=vec![None;rows.len()];let mut rejected=vec![None;rows.len()];
    for (id,c) in boundary.candidates.iter().enumerate(){
        for evidence in &c.evidence{
            if let e::Evidence::CallSite{row,predicate}=*evidence{
                if accepted.get_mut(row).ok_or(Error::Invariant)?.replace((id,predicate)).is_some(){return Err(Error::Invariant)}
            }
        }
    }
    for r in &boundary.rejected{
        if let e::Evidence::CallSite{row,predicate}=r.evidence{
            if rejected.get_mut(row).ok_or(Error::Invariant)?.replace((r.target,r.reason,predicate)).is_some(){return Err(Error::Invariant)}
        }
    }
    let mut sites=Vec::new();let mut links=Vec::new();
    for (row,r) in rows.iter().enumerate(){
        let f::Transfer::Call(target)=r.transfer else{continue};
        let destination=match (accepted[row],rejected[row]){
            (Some((id,p)),None) if p==r.predicate&&target==f::Target::Address(boundary.candidates[id].address)=>Destination::Candidate(id),
            (None,Some((t,reason,p))) if t==target&&p==r.predicate=>Destination::Rejected{target,reason},
            _=>return Err(Error::Invariant),
        };
        let block=boundary.graph.analysis.block_for_row(row).ok_or(Error::Invariant)?;
        let owners=boundary.owners[block].clone();
        let site=sites.len();
        if let Destination::Candidate(to)=destination{
            if owners.len()>MAX_LINKS-links.len(){return Err(Error::LinkBudget)}
            for &from in &owners{links.push(Link{from,to,site});}
        }
        sites.push(Site{row,address:r.address,block,owners,destination,predicate:r.predicate});
    }
    links.sort_unstable();
    let (components,component_of)=components(boundary.functions.len(),&links);
    Ok(Analysis{boundary,sites,links,components,component_of})
}
