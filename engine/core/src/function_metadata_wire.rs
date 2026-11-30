//! NDFN v1: bounded, typed pages of local function candidates.
//! Each query rebuilds the same analysis; IDs are local to identical inputs.
use crate::{function_call_graph as c,function_boundary as b,function_entry as e,control_flow_graph as g,control_transfer as f,instruction_route::Architecture as A};
pub const VERSION:u8=1;
pub const HEADER:usize=72;
pub const RECORD:usize=48;
pub const MAX_PAGE:usize=128;
pub const MAX_OUTPUT:usize=HEADER+MAX_PAGE*RECORD;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{InvalidQuery,Analysis(c::Error),Invariant}
fn put32(out:&mut Vec<u8>,n:usize)->Result<(),Error>{out.extend_from_slice(&u32::try_from(n).map_err(|_|Error::Invariant)?.to_le_bytes());Ok(())}
fn put64(out:&mut Vec<u8>,n:u64){out.extend_from_slice(&n.to_le_bytes());}
fn pred(p:f::Predicate)->(usize,usize){match p{f::Predicate::Unconditional=>(0,0),f::Predicate::Condition(v)=>(1,v as usize),f::Predicate::RegisterTest=>(2,0),f::Predicate::ThumbContextUnverified=>(3,0)}}
fn evidence(v:e::Evidence)->(usize,usize,usize,usize){match v{e::Evidence::ExplicitSeed{index}=>(1,index,0,0),e::Evidence::CallSite{row,predicate}=>{let (p,v)=pred(predicate);(2,row,p,v)}}}
fn reason(r:e::Rejection)->usize{match r{e::Rejection::OutsideWindow=>1,e::Rejection::UndecodedTail=>2,e::Rejection::InteriorInstruction=>3,e::Rejection::UnknownInstruction=>4,e::Rejection::Indirect=>5,e::Rejection::Overflow=>6}}
fn target(t:f::Target)->(usize,u64){match t{f::Target::Address(a)=>(1,a),f::Target::Indirect=>(2,0),f::Target::Overflow=>(3,0)}}
fn edge(k:g::Kind)->usize{match k{g::Kind::Sequential=>0,g::Kind::Jump=>1,g::Kind::Call=>2,g::Kind::PossibleReturn=>3,g::Kind::PredicateFalse=>4,g::Kind::Return=>5,g::Kind::Trap=>6,g::Kind::Unknown=>7}}
fn frontier(v:b::Frontier)->Result<(usize,u64),Error>{
    use g::Destination as D;
    Ok(match v{
        b::Frontier::OtherEntry(i)=>(1,i as u64),b::Frontier::UnknownBlock(i)=>(2,i as u64),
        b::Frontier::Exit(d)=>match d{D::InteriorInstruction(a)=>(3,a),D::Undecoded(a)=>(4,a),D::OutsideWindow(a)=>(5,a),
            D::Indirect=>(6,0),D::Overflow=>(7,0),D::Return=>(8,0),D::Trap=>(9,0),D::Unknown=>(10,0),D::EndOfWindow=>(11,0),D::Block(_)=>return Err(Error::Invariant)},
    })
}
/// mode: 1 functions, 2 member blocks, 3 sites, 4 site owners, 5 evidence,
/// 6 frontiers, 7 rejected entries, 8 outgoing links, 9 SCC members,
/// 10 block owners. Global modes require owner=0; other modes require a valid ID.
pub fn encode(arch:A,pc:u64,input:&[u8],seeds:&[u64],mode:u8,owner:usize,start:usize,limit:usize)->Result<Vec<u8>,Error>{
    if !(1..=10).contains(&mode)||limit==0||limit>MAX_PAGE||start>3*b::MAX_MEMBERSHIPS||owner>f::MAX_INPUT||(matches!(mode,1|3|7)&&owner!=0){return Err(Error::InvalidQuery)}
    let a=c::analyze(arch,pc,input,seeds).map_err(Error::Analysis)?;
    let bound=&a.boundary;let blocks=&bound.graph.analysis.blocks;
    let total=match mode{
        1=>bound.functions.len(),
        2=>bound.functions.get(owner).ok_or(Error::InvalidQuery)?.blocks.len(),
        3=>a.sites.len(),
        4=>a.sites.get(owner).ok_or(Error::InvalidQuery)?.owners.len(),
        5=>bound.candidates.get(owner).ok_or(Error::InvalidQuery)?.evidence.len(),
        6=>bound.functions.get(owner).ok_or(Error::InvalidQuery)?.boundaries.len(),
        7=>bound.rejected.len(),
        8=>{bound.functions.get(owner).ok_or(Error::InvalidQuery)?;a.outgoing(owner).len()},
        9=>a.components.get(owner).ok_or(Error::InvalidQuery)?.functions.len(),
        10=>bound.owners.get(owner).ok_or(Error::InvalidQuery)?.len(),
        _=>return Err(Error::InvalidQuery),
    };
    if start>total{return Err(Error::InvalidQuery)}
    let count=limit.min(total-start);let end=start+count;
    let code=match arch{A::X86=>1,A::X64=>2,A::A32=>3,A::Thumb=>4,A::A64=>5};
    let page=&bound.graph.analysis.page;
    let stop=match page.stop{f::Stop::Complete=>0,f::Stop::Unsupported=>1,f::Stop::Truncated=>2};
    let mut out=b"NDFN".to_vec();out.extend([VERSION,code,stop,mode]);put64(&mut out,pc);
    for n in [input.len(),page.consumed,bound.functions.len(),blocks.len(),a.sites.len(),a.components.len(),bound.rejected.len(),owner,start,total,count,if end<total{end}else{0},seeds.len(),bound.memberships]{put32(&mut out,n)?;}
    if out.len()!=HEADER{return Err(Error::Invariant)}
    for i in start..end{
        let mut v=[0usize;8];let mut q=[0u64;2];
        match mode{
            1=>{let f=&bound.functions[i];let c=&bound.candidates[i];let component=a.component_of[i];
                v=[i,f.entry,c.row,c.offset,f.blocks.len(),f.rows,f.bytes,component];
                q=[c.address,u64::from(f.possible_call_continuation)|u64::from(a.components[component].cyclic)<<1];},
            2=>{let id=bound.functions[owner].blocks[i];let b=&blocks[id];v=[id,b.first_row,b.row_count,b.offset,b.length,bound.owners[id].len(),0,0];q[0]=b.address;},
            3=>{let site=&a.sites[i];let (p,pv)=pred(site.predicate);
                let (r,t,d)=match site.destination{c::Destination::Candidate(id)=>(0,0,id as u64),c::Destination::Rejected{target:t,reason:r}=>{let (k,v)=target(t);(reason(r),k,v)}};
                v=[i,site.row,site.block,site.owners.len(),r,p,pv,t];q=[site.address,d];},
            4=>v[0]=a.sites[owner].owners[i],
            5=>{let (k,src,p,pv)=evidence(bound.candidates[owner].evidence[i]);v=[k,src,p,pv,0,0,0,0];},
            6=>{let b=bound.functions[owner].boundaries[i];let (p,pv)=pred(b.predicate);let (k,d)=frontier(b.frontier)?;
                v=[b.from,edge(b.kind),p,pv,k,0,0,0];q[0]=d;},
            7=>{let r=bound.rejected[i];let (k,src,p,pv)=evidence(r.evidence);let (t,d)=target(r.target);
                v=[i,k,src,p,pv,reason(r.reason),t,0];q[0]=d;},
            8=>{let l=a.outgoing(owner)[i];v=[l.from,l.to,l.site,0,0,0,0,0];},
            9=>v[0]=a.components[owner].functions[i],
            10=>v[0]=bound.owners[owner][i],
            _=>return Err(Error::Invariant),
        }
        for n in v{put32(&mut out,n)?;}for n in q{put64(&mut out,n);}
    }
    if out.len()!=HEADER+count*RECORD||out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    Ok(out)
}
