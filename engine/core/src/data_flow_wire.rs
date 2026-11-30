//! NDDF v1: bounded pages of local static GPR data-flow metadata.
//! Query engines are independent: a reaching-definition budget failure does
//! not disable access or liveness queries. IDs belong to the exact window.
use crate::{register_alias as a,register_access as access,basic_blocks as b,control_transfer as f,local_def_use as l,reaching_definitions as d,register_liveness as v,instruction_route::Architecture as A};
pub const VERSION:u8=1;
pub const HEADER:usize=64;
pub const RECORD:usize=48;
pub const MAX_PAGE:usize=128;
pub const MAX_OUTPUT:usize=HEADER+RECORD*MAX_PAGE;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{InvalidQuery,Alias(a::Error),Flow(f::Error),Local(l::Error),Reaching(d::Error),Liveness(v::Error),Invariant}
#[derive(Clone,Copy)]
struct Record{v:[u32;4],q:[u64;4]}
fn record(v:[usize;4],q:[u64;4])->Record{Record{v:v.map(|n|n as u32),q}}
fn storage(s:a::Storage)->usize{match s{a::Storage::X86(i)=>i as usize,a::Storage::Arm32(i)=>32+i as usize,a::Storage::Arm64(i)=>64+i as usize,a::Storage::Arm64Sp=>95}}
fn pred(p:f::Predicate)->usize{match p{f::Predicate::Unconditional=>0,f::Predicate::Condition(n)=>0x100+n as usize,f::Predicate::RegisterTest=>0x200,f::Predicate::ThumbContextUnverified=>0x300}}
fn coverage(c:access::Coverage)->usize{match c{access::Coverage::KnownGpr=>0,access::Coverage::Unknown=>1,access::Coverage::NotProjected=>2}}
fn local_origin(o:l::Origin)->(usize,usize){match o{l::Origin::BlockInput(i)=>(1,i),l::Origin::Instruction(i)=>(2,i),l::Origin::Opaque(i)=>(3,i)}}
fn reaching_origin(o:d::Origin)->(usize,usize){match o{d::Origin::Entry(i)=>(1,i),d::Origin::Instruction(i)=>(2,i),d::Origin::Opaque(i)=>(3,i),d::Origin::CallReturn(i)=>(4,i)}}
fn live_record(owner:usize,r:&v::Live)->Record{record([owner,storage(r.storage),0,0],[r.mask,0,0,0])}
fn fact_record(owner:usize,r:&d::Fact)->Record{let (kind,id)=reaching_origin(r.origin);record([owner,storage(r.storage),kind,id],[r.mask,r.zeroed,0,0])}
fn verify(a:&a::Analysis,b:&b::Analysis)->Result<(),Error>{
    if a.architecture!=b.page.architecture||a.consumed!=b.page.consumed||a.stop!=b.page.stop||a.rows.len()!=b.page.rows.len(){return Err(Error::Invariant)}
    for (r,f) in a.rows.iter().zip(&b.page.rows){if (r.address,r.offset,r.length,r.predicate)!=(f.address,f.offset,f.length,f.predicate){return Err(Error::Invariant)}}
    Ok(())
}
/// 1 instruction catalog; 2 row accesses; 3 local incoming links;
/// 4 reaching incoming links; 5 reaching block inputs;
/// 6/7 row live before/after; 8/9 block live entry/exit; 10 block catalog.
/// Global modes require owner=0; others require an exact row or block ID.
pub fn encode(arch:A,pc:u64,input:&[u8],mode:u8,owner:usize,start:usize,limit:usize)->Result<Vec<u8>,Error>{
    if !(1..=10).contains(&mode)||owner>4096||start>d::MAX_FACTS||limit==0||limit>MAX_PAGE||(matches!(mode,1|10)&&owner!=0){return Err(Error::InvalidQuery)}
    let basic=b::analyze(arch,pc,input).map_err(Error::Flow)?;
    let access=a::analyze(arch,pc,input).map_err(Error::Alias)?;verify(&access,&basic)?;
    let rows=access.rows.len();let blocks=basic.blocks.len();
    if matches!(mode,2|3|4|6|7)&&owner>=rows||matches!(mode,5|8|9)&&owner>=blocks{return Err(Error::InvalidQuery)}
    let mut records=Vec::new();let mut flags=0usize;let mut work=0usize;
    match mode{
        1=>for (id,r) in access.rows.iter().enumerate(){
            let block=basic.block_for_row(id).ok_or(Error::Invariant)?;
            records.push(record([id,block,coverage(r.coverage),pred(r.predicate)],[r.address,r.offset as u64,r.length as u64,r.accesses.len() as u64]));
        },
        2=>for r in &access.rows[owner].accesses{
            records.push(record([owner,storage(r.storage),0,0],[r.read,r.write,r.zeroed,r.definite_write]));
        },
        3=>{
            let result=l::analyze(arch,pc,input).map_err(Error::Local)?;
            if result.access!=access||result.blocks!=basic.blocks{return Err(Error::Invariant)}
            for r in result.incoming(owner){let (kind,id)=local_origin(r.origin);records.push(record([owner,storage(r.storage),kind,id],[r.mask,r.zeroed,0,0]));}
        },
        4|5=>{
            let result=d::analyze(arch,pc,input).map_err(Error::Reaching)?;
            if result.access!=access||result.graph.analysis!=basic{return Err(Error::Invariant)}
            work=result.work;
            let block=if mode==4{basic.block_for_row(owner).ok_or(Error::Invariant)?}else{owner};
            if result.reachable[block]{flags|=1;}
            if result.roots.binary_search(&block).is_ok(){flags|=2;}
            if mode==4{for r in result.incoming(owner){records.push(fact_record(owner,&r.fact));}}
            else{for r in &result.inputs[owner]{records.push(fact_record(owner,r));}}
        },
        6..=9=>{
            let result=v::analyze(arch,pc,input).map_err(Error::Liveness)?;
            if result.access!=access||result.graph.analysis!=basic{return Err(Error::Invariant)}
            work=result.work;
            let facts=match mode{
                6|7=>{let row=&result.rows[owner];if row.opaque{flags|=4;}if mode==6{&row.before}else{&row.after}},
                _=>{let block=&result.blocks[owner];if block.external_exit{flags|=8;}if mode==8{&block.entry}else{&block.exit}},
            };
            for r in facts{records.push(live_record(owner,r));}
        },
        10=>for (id,r) in basic.blocks.iter().enumerate(){records.push(record([id,r.first_row,r.row_count,0],[r.address,r.offset as u64,r.length as u64,0]));},
        _=>return Err(Error::InvalidQuery),
    }
    let total=records.len();if start>total{return Err(Error::InvalidQuery)}
    let count=limit.min(total-start);let end=start+count;
    let code=match arch{A::X86=>1,A::X64=>2,A::A32=>3,A::Thumb=>4,A::A64=>5};
    let stop=match access.stop{f::Stop::Complete=>0,f::Stop::Unsupported=>1,f::Stop::Truncated=>2};
    let mut out=b"NDDF".to_vec();out.extend([VERSION,code,stop,mode]);out.extend_from_slice(&pc.to_le_bytes());
    for n in [input.len(),access.consumed,rows,blocks,owner,start,total,count,if end<total{end}else{0},flags,work,0]{
        out.extend_from_slice(&u32::try_from(n).map_err(|_|Error::Invariant)?.to_le_bytes());
    }
    for r in &records[start..end]{for n in r.v{out.extend_from_slice(&n.to_le_bytes());}for n in r.q{out.extend_from_slice(&n.to_le_bytes());}}
    if out.len()!=HEADER+count*RECORD||out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    Ok(out)
}
