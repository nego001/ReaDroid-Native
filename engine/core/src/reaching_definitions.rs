//! Bounded may-reaching GPR definitions over the candidate local CFG.
//! Intraprocedural edges only: callees are independent roots and possible
//! returns erase provenance (no ABI or callee summary). No path feasibility,
//! indirect target recovery, or whole-program completeness is claimed.
use crate::{register_alias as a,register_access as access,control_flow_graph as g,control_transfer as f,instruction_route::Architecture as A,local_def_use as local};
use std::collections::{BTreeMap,BTreeSet,VecDeque};
pub const MAX_FACTS:usize=262144;
pub const MAX_WORK:usize=4_194_304;
pub const MAX_LINKS:usize=65536;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Alias(a::Error),Flow(f::Error),Invariant,Budget}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Origin{Entry(usize),Instruction(usize),Opaque(usize),CallReturn(usize)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Fact{pub storage:a::Storage,pub origin:Origin,pub mask:u64,pub zeroed:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Link{pub block:usize,pub use_row:usize,pub fact:Fact}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{
    pub access:a::Analysis,pub graph:g::Graph,pub roots:Vec<usize>,
    pub inputs:Vec<Vec<Fact>>,pub reachable:Vec<bool>,pub links:Vec<Link>,pub work:usize,
}
impl Analysis{
    pub fn incoming(&self,row:usize)->&[Link]{
        let lo=self.links.partition_point(|l|l.use_row<row);
        let hi=self.links.partition_point(|l|l.use_row<=row);
        &self.links[lo..hi]
    }
}
type State=BTreeMap<(a::Storage,Origin),(u64,u64)>;
fn tick(work:&mut usize,n:usize)->Result<(),Error>{
    *work=work.checked_add(n).ok_or(Error::Budget)?;
    if *work>MAX_WORK{return Err(Error::Budget)}Ok(())
}
fn seed(domain:&BTreeSet<a::Storage>,origin:Origin,full:u64)->State{
    domain.iter().map(|&s|((s,origin),(full,0))).collect()
}
fn facts(s:State)->Vec<Fact>{
    s.into_iter().map(|((storage,origin),(mask,zeroed))|Fact{storage,origin,mask,zeroed}).collect()
}
fn merge(dst:&mut State,src:&State,stored:&mut usize,work:&mut usize)->Result<bool,Error>{
    tick(work,src.len()+1)?;
    let mut changed=false;
    for (&key,&(mask,zeroed)) in src{
        if let Some(v)=dst.get_mut(&key){
            let n=(v.0|mask,v.1|zeroed);if *v!=n{*v=n;changed=true;}
        }else{
            if *stored>=MAX_FACTS{return Err(Error::Budget)}
            dst.insert(key,(mask,zeroed));*stored+=1;changed=true;
        }
    }
    Ok(changed)
}
fn step(state:&mut State,row:&a::Row,id:usize,domain:&BTreeSet<a::Storage>,full:u64,work:&mut usize)->Result<(),Error>{
    tick(work,1)?;
    if row.coverage!=access::Coverage::KnownGpr{
        tick(work,domain.len())?;*state=seed(domain,Origin::Opaque(id),full);return Ok(())
    }
    for v in &row.accesses{
        let affected=v.write|v.zeroed;
        if (v.read|affected)&!full!=0||v.write&v.zeroed!=0||v.definite_write&!affected!=0{return Err(Error::Invariant)}
        if affected==0{continue}
        tick(work,state.len()+1)?;
        state.retain(|&(s,_),(mask,zeroed)|{
            if s==v.storage{*mask&=!v.definite_write;*zeroed&=*mask;}
            *mask!=0
        });
        let key=(v.storage,Origin::Instruction(id));
        if !state.contains_key(&key)&&state.len()>=MAX_FACTS{return Err(Error::Budget)}
        let d=state.entry(key).or_insert((0,0));d.0|=affected;d.1|=v.zeroed;
    }
    Ok(())
}
pub fn analyze(arch:A,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let access=a::analyze(arch,pc,input).map_err(Error::Alias)?;
    let graph=g::analyze(arch,pc,input).map_err(Error::Flow)?;
    let n=graph.analysis.blocks.len();
    if access.consumed!=graph.analysis.page.consumed||access.stop!=graph.analysis.page.stop||access.rows.len()!=graph.analysis.page.rows.len(){return Err(Error::Invariant)}
    let mut domain=BTreeSet::new();
    for (r,flow) in access.rows.iter().zip(&graph.analysis.page.rows){
        if (r.address,r.offset,r.length,r.predicate)!=(flow.address,flow.offset,flow.length,flow.predicate){return Err(Error::Invariant)}
        for v in &r.accesses{domain.insert(v.storage);}
    }
    let full=local::full_mask(arch);
    let mut predecessors=vec![0usize;n];let mut root=vec![false;n];
    if n>0{root[0]=true;}
    for edge in &graph.edges{
        if let g::Destination::Block(to)=edge.destination{
            if edge.kind==g::Kind::Call{root[to]=true;}else{predecessors[to]+=1;}
        }
    }
    for i in 0..n{if predecessors[i]==0{root[i]=true;}}
    let roots:Vec<_>=(0..n).filter(|&i|root[i]).collect();
    let mut inputs=vec![State::new();n];let mut reachable=vec![false;n];
    let mut queued=vec![false;n];let mut queue=VecDeque::new();
    let mut stored=0;let mut work=0;
    for &i in &roots{
        merge(&mut inputs[i],&seed(&domain,Origin::Entry(i),full),&mut stored,&mut work)?;
        reachable[i]=true;queued[i]=true;queue.push_back(i);
    }
    while let Some(id)=queue.pop_front(){
        queued[id]=false;let block=&graph.analysis.blocks[id];
        tick(&mut work,inputs[id].len()+1)?;
        let mut state=inputs[id].clone();
        let tail=block.first_row+block.row_count-1;
        let call=matches!(graph.analysis.page.rows[tail].transfer,f::Transfer::Call(_));
        let mut before_call=None;
        for row in block.first_row..=tail{
            if call&&row==tail{tick(&mut work,state.len())?;before_call=Some(state.clone());}
            step(&mut state,&access.rows[row],row,&domain,full,&mut work)?;
        }
        for edge in graph.outgoing(id){
            let g::Destination::Block(to)=edge.destination else{continue};
            if edge.kind==g::Kind::Call{continue}
            let opaque;
            let outgoing=if edge.kind==g::Kind::PossibleReturn{
                tick(&mut work,domain.len())?;opaque=seed(&domain,Origin::CallReturn(tail),full);&opaque
            }else if call&&edge.kind==g::Kind::PredicateFalse{before_call.as_ref().ok_or(Error::Invariant)?}
            else{&state};
            let changed=merge(&mut inputs[to],outgoing,&mut stored,&mut work)?;
            let first=!reachable[to];reachable[to]=true;
            if (first||changed)&&!queued[to]{queued[to]=true;queue.push_back(to);}
        }
    }
    // Extract links only after the fixed point, not from transient worklist states.
    let mut links=Vec::new();
    for (id,block) in graph.analysis.blocks.iter().enumerate(){
        if !reachable[id]{continue}
        tick(&mut work,inputs[id].len()+1)?;let mut state=inputs[id].clone();
        for row_id in block.first_row..block.first_row+block.row_count{
            let row=&access.rows[row_id];
            if row.coverage==access::Coverage::KnownGpr{
                for v in &row.accesses{
                    if v.read==0{continue}
                    tick(&mut work,state.len()+1)?;let mut covered=0;
                    for (&(storage,origin),&(mask,zeroed)) in &state{
                        if storage!=v.storage{continue}let mask=mask&v.read;if mask==0{continue}
                        if links.len()>=MAX_LINKS{return Err(Error::Budget)}
                        covered|=mask;links.push(Link{block:id,use_row:row_id,fact:Fact{storage,origin,mask,zeroed:zeroed&mask}});
                    }
                    if covered!=v.read{return Err(Error::Invariant)}
                }
            }
            step(&mut state,row,row_id,&domain,full,&mut work)?;
        }
    }
    Ok(Analysis{access,graph,roots,inputs:inputs.into_iter().map(facts).collect(),reachable,links,work})
}
