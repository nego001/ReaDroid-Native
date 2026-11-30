//! Shared verification of independently encoded instruction streams.
use crate::instruction_route as route;
use std::io;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WindowStop { Complete, Unsupported, Truncated }
fn inconsistent()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"inconsistent executable instruction streams")}
fn field(b:&[u8],p:usize,n:usize)->io::Result<u64>{
    let end=p.checked_add(n).ok_or_else(inconsistent)?;
    let slice=b.get(p..end).ok_or_else(inconsistent)?;
    if n>8{return Err(inconsistent())}
    let mut raw=[0u8;8];raw[..n].copy_from_slice(slice);Ok(u64::from_le_bytes(raw))
}
/// Cross-check the row coordinates, source bytes, and Unknown projection state
/// of independently encoded streams. The wire encoders own tag semantics.
pub(crate) fn verify(ndim:&[u8],ndop:&[u8],architecture:route::Architecture,address:u64,bytes:&[u8])->io::Result<(WindowStop,usize,usize)>{
    if ndim.get(..4)!=Some(b"NDIM")||ndop.get(..4)!=Some(b"NDOP")||ndim.get(4..16)!=ndop.get(4..16){return Err(inconsistent())}
    let arch=match architecture{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5};
    if field(ndim,4,1)?!=1||field(ndim,5,1)?!=arch||field(ndim,7,1)?!=0{return Err(inconsistent())}
    let stop=match field(ndim,6,1)?{0=>WindowStop::Complete,1=>WindowStop::Unsupported,2=>WindowStop::Truncated,_=>return Err(inconsistent())};
    let consumed=field(ndim,8,4)? as usize;let count=field(ndim,12,4)? as usize;
    if consumed>bytes.len()||count>consumed||(stop==WindowStop::Complete)!=(consumed==bytes.len()){return Err(inconsistent())}
    let (mut m,mut o,mut off)=(16usize,16usize,0usize);
    for _ in 0..count{
        let addr=address.checked_add(off as u64).ok_or_else(inconsistent)?;
        let len=field(ndim,m+8,1)? as usize;
        let family=field(ndim,m+9,2)?;
        let state=field(ndop,o+11,1)?;
        let n=field(ndop,o+12,1)? as usize;
        if len==0||len>15||off+len>consumed||field(ndim,m,8)?!=addr||field(ndop,o,8)?!=addr||
            field(ndop,o+8,2)?!=off as u64||field(ndop,o+10,1)?!=len as u64||state>2||
            (state==1)!=(family==0)||n>8||(state!=0&&n!=0)||field(ndop,o+13,1)?!=0{return Err(inconsistent())}
        m+=11;o+=14;
        if ndim.get(m..m+len)!=bytes.get(off..off+len){return Err(inconsistent())}
        for _ in 0..n{
            let tag=field(ndop,o,1)?;let size=field(ndop,o+1,1)? as usize;
            if !(1..=19).contains(&tag)||size==0||ndop.get(o+2..o+2+size).is_none(){return Err(inconsistent())}
            o+=2+size;
        }
        m+=len;off+=len;
    }
    if off!=consumed||m!=ndim.len()||o!=ndop.len(){return Err(inconsistent())}
    Ok((stop,consumed,count))
}
