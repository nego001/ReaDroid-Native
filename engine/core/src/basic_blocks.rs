//! Partition a bounded linear decode into candidate basic blocks.
//! Leaders come only from exact decoded row boundaries. Unknown operations
//! form singleton barriers; no reachability or function discovery is claimed.
use crate::{control_transfer as f,instruction_route as route};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum End{Transfer(f::Transfer,f::Predicate),NextLeader,DecodedBoundary(f::Stop)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Block{
    pub first_row:usize,pub row_count:usize,pub address:u64,pub offset:usize,pub length:usize,pub end:End,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub page:f::Page,pub blocks:Vec<Block>}
impl Analysis{
    /// Exact leader lookup; neither interior bytes nor interior rows are leaders.
    pub fn block_at(&self,address:u64)->Option<usize>{
        self.blocks.binary_search_by_key(&address,|b|b.address).ok()
    }
    pub fn block_for_row(&self,row:usize)->Option<usize>{
        let i=self.blocks.partition_point(|b|b.first_row<=row).checked_sub(1)?;
        let b=&self.blocks[i];(row-b.first_row<b.row_count).then_some(i)
    }
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Analysis,f::Error>{
    partition(f::decode(architecture,pc,input)?,&[])
}
/// Additional leaders are exact, caller-selected decoded row indices.
pub(crate) fn partition(page:f::Page,additional:&[usize])->Result<Analysis,f::Error>{
    let rows=&page.rows;
    let mut leaders=vec![false;rows.len()];
    if !rows.is_empty(){leaders[0]=true;}
    for &row in additional{*leaders.get_mut(row).ok_or(f::Error::Invariant)?=true;}
    for (i,r) in rows.iter().enumerate(){
        if r.transfer!=f::Transfer::Sequential&&i+1<rows.len(){leaders[i+1]=true;}
        if r.transfer==f::Transfer::Unknown{leaders[i]=true;}
        if let f::Transfer::Jump(f::Target::Address(a))|f::Transfer::Call(f::Target::Address(a))=r.transfer{
            if let Ok(j)=rows.binary_search_by_key(&a,|row|row.address){leaders[j]=true;}
        }
    }
    let mut blocks=Vec::new();
    let mut first=0;
    while first<rows.len(){
        let mut end=first+1;
        while end<rows.len()&&!leaders[end]{end+=1;}
        let head=rows[first];let tail=rows[end-1];
        let reason=if tail.transfer!=f::Transfer::Sequential{End::Transfer(tail.transfer,tail.predicate)}
            else if end<rows.len(){End::NextLeader}
            else{End::DecodedBoundary(page.stop)};
        blocks.push(Block{first_row:first,row_count:end-first,address:head.address,offset:head.offset,
            length:tail.offset+tail.length-head.offset,end:reason});
        first=end;
    }
    Ok(Analysis{page,blocks})
}
