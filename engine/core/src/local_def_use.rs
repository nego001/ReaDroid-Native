//! Intra-block GPR definition/use dependencies. No execution, value
//! evaluation, memory aliasing, or propagation between blocks.
//! Conditional writes preserve alternatives. Unknown semantics replace
//! provenance with an explicit opaque origin, not an empty state.
use crate::{register_alias as a,register_access as access,basic_blocks as b,control_transfer as f,instruction_route::Architecture as A};
use std::collections::BTreeMap;
pub const MAX_LINKS:usize=65536;
pub const MAX_DEFINITIONS:usize=65536;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Alias(a::Error),Flow(f::Error),Invariant,Budget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Origin{BlockInput(usize),Instruction(usize),Opaque(usize)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Definition{pub origin:Origin,pub mask:u64,pub zeroed:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Link{pub block:usize,pub use_row:usize,pub storage:a::Storage,pub origin:Origin,pub mask:u64,pub zeroed:u64}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub access:a::Analysis,pub blocks:Vec<b::Block>,pub links:Vec<Link>}
impl Analysis{
    pub fn incoming(&self,row:usize)->&[Link]{
        let lo=self.links.partition_point(|l|l.use_row<row);
        let hi=self.links.partition_point(|l|l.use_row<=row);
        &self.links[lo..hi]
    }
}
pub(crate) fn full_mask(arch:A)->u64{if matches!(arch,A::X64|A::A64){u64::MAX}else{0xffffffff}}
pub fn analyze(arch:A,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let access=a::analyze(arch,pc,input).map_err(Error::Alias)?;
    let graph=b::analyze(arch,pc,input).map_err(Error::Flow)?;
    if access.consumed!=graph.page.consumed||access.stop!=graph.page.stop||access.rows.len()!=graph.page.rows.len(){return Err(Error::Invariant)}
    for (r,g) in access.rows.iter().zip(&graph.page.rows){
        if (r.address,r.offset,r.length,r.predicate)!=(g.address,g.offset,g.length,g.predicate){return Err(Error::Invariant)}
    }
    let mut links=Vec::new();let full=full_mask(arch);
    for (block_id,block) in graph.blocks.iter().enumerate(){
        let mut state=BTreeMap::<a::Storage,Vec<Definition>>::new();
        let mut default_origin=Origin::BlockInput(block_id);
        let mut definitions=0usize;
        for row_id in block.first_row..block.first_row+block.row_count{
            let row=&access.rows[row_id];
            if row.coverage!=access::Coverage::KnownGpr{
                state.clear();definitions=0;default_origin=Origin::Opaque(row_id);continue
            }
            // Resolve all reads against the pre-instruction state.
            for v in &row.accesses{
                if (v.read|v.write|v.zeroed)&!full!=0||v.write&v.zeroed!=0||v.definite_write&!(v.write|v.zeroed)!=0{return Err(Error::Invariant)}
                if v.read==0{continue}
                if let Some(defs)=state.get(&v.storage){
                    let mut covered=0;
                    for d in defs{
                        let mask=d.mask&v.read;if mask==0{continue}
                        if links.len()==MAX_LINKS{return Err(Error::Budget)}
                        covered|=mask;links.push(Link{block:block_id,use_row:row_id,storage:v.storage,origin:d.origin,mask,zeroed:d.zeroed&mask});
                    }
                    if covered!=v.read{return Err(Error::Invariant)}
                }else{
                    if links.len()==MAX_LINKS{return Err(Error::Budget)}
                    links.push(Link{block:block_id,use_row:row_id,storage:v.storage,origin:default_origin,mask:v.read,zeroed:0});
                }
            }
            for v in &row.accesses{
                let affected=v.write|v.zeroed;if affected==0{continue}
                let defs=state.entry(v.storage).or_insert_with(||{definitions+=1;vec![Definition{origin:default_origin,mask:full,zeroed:0}]});
                let before=defs.len();
                for d in defs.iter_mut(){d.mask&=!v.definite_write;d.zeroed&=d.mask;}
                defs.retain(|d|d.mask!=0);definitions-=before-defs.len();
                if definitions>=MAX_DEFINITIONS{return Err(Error::Budget)}
                defs.push(Definition{origin:Origin::Instruction(row_id),mask:affected,zeroed:v.zeroed});definitions+=1;
            }
        }
    }
    Ok(Analysis{access,blocks:graph.blocks,links})
}
