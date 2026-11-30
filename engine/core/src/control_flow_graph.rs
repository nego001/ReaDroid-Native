//! Local candidate control-flow graph over a bounded linear decode.
//! Edges describe possible transfers, not observed execution or complete reachability.
//! A call continuation is hypothetical (callee may not return). Unknown operations
//! and undecoded bytes do not acquire invented successors.
use crate::{basic_blocks as b,control_transfer as f,instruction_route as route};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Destination{
    Block(usize),InteriorInstruction(u64),Undecoded(u64),OutsideWindow(u64),
    Indirect,Overflow,Return,Trap,Unknown,EndOfWindow,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Kind{Sequential,Jump,Call,PossibleReturn,PredicateFalse,Return,Trap,Unknown}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Edge{pub from:usize,pub kind:Kind,pub destination:Destination,pub predicate:f::Predicate}
#[derive(Debug,PartialEq,Eq)]
pub struct Graph{pub analysis:b::Analysis,pub edges:Vec<Edge>}
impl Graph{
    pub fn outgoing(&self,block:usize)->&[Edge]{
        let start=self.edges.partition_point(|e|e.from<block);
        let end=self.edges.partition_point(|e|e.from<=block);
        &self.edges[start..end]
    }
}
fn classify(a:&b::Analysis,pc:u64,requested:usize,address:u64)->Destination{
    if let Some(i)=a.block_at(address){return Destination::Block(i)}
    let Some(relative)=address.checked_sub(pc) else{return Destination::OutsideWindow(address)};
    if relative>=requested as u64{return Destination::OutsideWindow(address)}
    if relative>=a.page.consumed as u64{return Destination::Undecoded(address)}
    // All direct targets at exact row boundaries were made leaders.
    Destination::InteriorInstruction(address)
}
fn target(a:&b::Analysis,pc:u64,n:usize,t:f::Target)->Destination{
    match t{f::Target::Address(v)=>classify(a,pc,n,v),f::Target::Indirect=>Destination::Indirect,f::Target::Overflow=>Destination::Overflow}
}
fn continuation(a:&b::Analysis,pc:u64,n:usize,block:&b::Block)->Destination{
    let offset=block.offset+block.length;
    if offset==n{return Destination::EndOfWindow}
    match pc.checked_add(offset as u64){Some(v)=>classify(a,pc,n,v),None=>Destination::Overflow}
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Graph,f::Error>{
    from_analysis(b::analyze(architecture,pc,input)?,pc,input.len())
}
pub(crate) fn from_analysis(analysis:b::Analysis,pc:u64,requested:usize)->Result<Graph,f::Error>{
    let mut edges=Vec::with_capacity(analysis.blocks.len()*2);
    use f::Transfer as T;
    use f::Predicate as P;
    for (i,block) in analysis.blocks.iter().enumerate(){
        let tail=analysis.page.rows[block.first_row+block.row_count-1];
        let next=continuation(&analysis,pc,requested,block);
        let mut add=|kind,destination,predicate|edges.push(Edge{from:i,kind,destination,predicate});
        match block.end{
            b::End::NextLeader|b::End::DecodedBoundary(_)=>add(Kind::Sequential,next,tail.predicate),
            b::End::Transfer(transfer,predicate)=>{
                let conditional=predicate!=P::Unconditional;
                match transfer{
                    T::Jump(t)=>add(Kind::Jump,target(&analysis,pc,requested,t),predicate),
                    T::Call(t)=>{
                        add(Kind::Call,target(&analysis,pc,requested,t),predicate);
                        add(Kind::PossibleReturn,next,predicate);
                    },
                    T::Return=>add(Kind::Return,Destination::Return,predicate),
                    T::Trap=>add(Kind::Trap,Destination::Trap,predicate),
                    T::Unknown=>add(Kind::Unknown,Destination::Unknown,predicate),
                    T::Sequential=>return Err(f::Error::Invariant),
                }
                // Unknown may transfer even when predicated. No guessed continuation.
                if conditional&&transfer!=T::Unknown{add(Kind::PredicateFalse,next,predicate);}
            }
        }
    }
    Ok(Graph{analysis,edges})
}
