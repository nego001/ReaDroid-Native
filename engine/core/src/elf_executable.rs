//! Conservative ELF executable-section selection, not proof of instruction
//! boundaries or code validity. No fallback to entire executable segments.
use crate::{ReadSession,elf_structure as elf,instruction_route as route};
use std::io::{self,Read,Seek};
pub const MAX_PAGE:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Region {pub section:usize,pub file_offset:u64,pub address:u64,pub size:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Exclusion {NotCodeSection,NotMapped,AmbiguousMapping,NonExecutableMapping}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Rejected {pub section:usize,pub reason:Exclusion}
pub struct Inspector<R:Read+Seek>{
    session:ReadSession<R>,
    selection:route::Selection,
    regions:Vec<Region>,
    rejected:Vec<Rejected>,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Window {pub architecture:route::Architecture,pub section:usize,pub file_offset:u64,pub address:u64,pub bytes:Vec<u8>,pub remaining:u64}
fn invalid(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::InvalidInput,s)}
fn unsupported(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::Unsupported,s)}
fn overlap(a:u64,an:u64,b:u64,bn:u64)->bool{
    an!=0&&bn!=0&&a<b.saturating_add(bn)&&b<a.saturating_add(an)
}
fn classify(s:&elf::Section,image:&elf::Image)->Result<(),Exclusion>{
    // Only nonempty allocated executable PROGBITS; compressed and NOBITS excluded.
    if s.kind!=1||s.size==0||s.flags&6!=6||s.flags&0x800!=0{return Err(Exclusion::NotCodeSection)}
    let mut matching=None;
    for p in &image.segments{
        if p.kind!=1||!overlap(s.address,s.size,p.vaddr,p.memory_size){continue}
        if matching.is_some(){return Err(Exclusion::AmbiguousMapping)}
        matching=Some(p);
    }
    let p=matching.ok_or(Exclusion::NotMapped)?;
    let delta=s.address.checked_sub(p.vaddr).ok_or(Exclusion::NotMapped)?;
    if delta.checked_add(s.size).is_none_or(|end|end>p.file_size)||
        p.offset.checked_add(delta)!=Some(s.offset){return Err(Exclusion::NotMapped)}
    if p.flags&1==0{return Err(Exclusion::NonExecutableMapping)}
    Ok(())
}
impl<R:Read+Seek> Inspector<R>{
    pub fn open(mut session:ReadSession<R>)->io::Result<Self>{
        let verdict=elf::inspect(&mut session)?;
        let selection=route::select_elf(&verdict).map_err(|_|unsupported("ELF architecture or structure unsupported"))?;
        let elf::Verdict::Checked(image)=verdict else{return Err(unsupported("unverified ELF"))};
        // ET_EXEC / ET_DYN only. Relocatable files need distinct address semantics.
        if !matches!(image.kind,2|3){return Err(unsupported("ELF executable image required"))}
        let mut regions=Vec::new();let mut rejected=Vec::new();
        for (section,s) in image.sections.iter().enumerate(){
            session.cancellation.check()?;
            if s.flags&4==0{continue}
            match classify(s,&image){
                Ok(())=>regions.push(Region{section,file_offset:s.offset,address:s.address,size:s.size}),
                Err(reason)=>rejected.push(Rejected{section,reason}),
            }
        }
        // Reject conflicting candidate sections rather than picking a winner.
        let mut clean=Vec::new();
        for (i,r) in regions.iter().enumerate(){
            session.cancellation.check()?;
            if regions.iter().enumerate().any(|(j,q)|i!=j&&(overlap(r.address,r.size,q.address,q.size)||overlap(r.file_offset,r.size,q.file_offset,q.size))){
                rejected.push(Rejected{section:r.section,reason:Exclusion::AmbiguousMapping});
            }else{clean.push(*r);}
        }
        rejected.sort_by_key(|r|r.section);
        Ok(Self{session,selection,regions:clean,rejected})
    }
    pub fn selection(&self)->route::Selection{self.selection}
    pub fn regions(&self)->&[Region]{&self.regions}
    pub fn rejected(&self)->&[Rejected]{&self.rejected}
    pub fn remaining_budget(&self)->u64{self.session.remaining_budget()}
    /// Exact requested extent; no silent rounding or cross-section reads.
    /// Caller must independently establish an instruction boundary.
    pub fn read(&mut self,section:usize,relative:u64,length:usize,state:Option<route::ArmState>)->io::Result<Window>{
        self.session.cancellation.check()?;
        let architecture=route::resolve(self.selection,state).map_err(|_|invalid("explicit ARM state required or conflicting state"))?;
        let region=*self.regions.iter().find(|r|r.section==section).ok_or_else(||invalid("unverified executable region"))?;
        if length==0||length>MAX_PAGE||relative.checked_add(length as u64).is_none_or(|end|end>region.size){return Err(invalid("executable window bounds"))}
        let address=region.address.checked_add(relative).ok_or_else(||invalid("address overflow"))?;
        let file_offset=region.file_offset.checked_add(relative).ok_or_else(||invalid("file offset overflow"))?;
        let alignment=match architecture{route::Architecture::A32|route::Architecture::A64=>4,route::Architecture::Thumb=>2,_=>1};
        if address%alignment!=0||length as u64%alignment!=0{return Err(invalid("instruction window alignment"))}
        let bytes=self.session.read_window(file_offset,length)?.bytes;
        self.session.cancellation.check()?;
        Ok(Window{architecture,section,file_offset,address,bytes,remaining:region.size-relative-length as u64})
    }
}

/// A decoded window owns both wire streams, tied to one read-only snapshot.
/// Addresses are ELF virtual coordinates; file offsets remain separate.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WindowStop { Complete, Unsupported, Truncated }
#[derive(Debug,PartialEq,Eq)]
pub struct DecodedWindow {
    pub architecture:route::Architecture,
    pub section:usize,pub relative:u64,pub file_offset:u64,pub address:u64,
    pub requested:usize,pub consumed:usize,pub rows:usize,pub stop:WindowStop,
    pub section_remaining:u64,
    /// A candidate continuation only after a complete decoded window.
    /// Does not certify a code boundary or ARM state beyond the window.
    pub next_relative:Option<u64>,
    ndim:Vec<u8>,ndop:Vec<u8>,raw:Vec<u8>,
}
impl DecodedWindow {
    pub fn raw(&self)->&[u8]{&self.raw}
    pub fn metadata(&self)->&[u8]{&self.ndim}
    pub fn operands(&self)->&[u8]{&self.ndop}
}
fn inconsistent()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"inconsistent ELF instruction streams")}
fn field(b:&[u8],p:usize,n:usize)->io::Result<u64>{
    let end=p.checked_add(n).ok_or_else(inconsistent)?;
    let slice=b.get(p..end).ok_or_else(inconsistent)?;
    if n>8{return Err(inconsistent())}
    let mut raw=[0u8;8];raw[..n].copy_from_slice(slice);Ok(u64::from_le_bytes(raw))
}
/// Cross-check the row coordinates, source bytes, and Unknown projection state
/// of independently encoded streams. The wire encoders own tag semantics.
fn verify(ndim:&[u8],ndop:&[u8],w:&Window)->io::Result<(WindowStop,usize,usize)>{
    if ndim.get(..4)!=Some(b"NDIM")||ndop.get(..4)!=Some(b"NDOP")||ndim.get(4..16)!=ndop.get(4..16){return Err(inconsistent())}
    let arch=match w.architecture{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5};
    if field(ndim,4,1)?!=1||field(ndim,5,1)?!=arch||field(ndim,7,1)?!=0{return Err(inconsistent())}
    let stop=match field(ndim,6,1)?{0=>WindowStop::Complete,1=>WindowStop::Unsupported,2=>WindowStop::Truncated,_=>return Err(inconsistent())};
    let consumed=field(ndim,8,4)? as usize;let count=field(ndim,12,4)? as usize;
    if consumed>w.bytes.len()||count>consumed||(stop==WindowStop::Complete)!=(consumed==w.bytes.len()){return Err(inconsistent())}
    let (mut m,mut o,mut off)=(16usize,16usize,0usize);
    for _ in 0..count{
        let addr=w.address.checked_add(off as u64).ok_or_else(inconsistent)?;
        let len=field(ndim,m+8,1)? as usize;
        let family=field(ndim,m+9,2)?;
        let state=field(ndop,o+11,1)?;
        let n=field(ndop,o+12,1)? as usize;
        if len==0||len>15||off+len>consumed||field(ndim,m,8)?!=addr||field(ndop,o,8)?!=addr||
            field(ndop,o+8,2)?!=off as u64||field(ndop,o+10,1)?!=len as u64||state>2||
            (state==1)!=(family==0)||n>8||(state!=0&&n!=0)||field(ndop,o+13,1)?!=0{return Err(inconsistent())}
        m+=11;o+=14;
        if ndim.get(m..m+len)!=w.bytes.get(off..off+len){return Err(inconsistent())}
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
impl<R:Read+Seek> Inspector<R>{
    /// The same snapshot feeds both decoders. No arbitrary file access occurs
    /// after the bounded read. Partial/failed decodes never advance the cursor.
    pub fn decode_window(&mut self,section:usize,relative:u64,length:usize,state:Option<route::ArmState>)->io::Result<DecodedWindow>{
        let w=self.read(section,relative,length,state)?;
        let ndim=crate::instruction_metadata::encode(w.architecture,w.address,&w.bytes)
            .map_err(|_|invalid("ELF metadata decode rejected"))?;
        self.session.cancellation.check()?;
        let ndop=crate::instruction_operand_wire::encode(w.architecture,w.address,&w.bytes)
            .map_err(|_|invalid("ELF operand decode rejected"))?;
        self.session.cancellation.check()?;
        let (stop,consumed,rows)=verify(&ndim,&ndop,&w)?;
        let section_remaining=w.remaining+(length-consumed) as u64;
        let next_relative=if stop==WindowStop::Complete&&w.remaining>0{Some(relative+length as u64)}else{None};
        self.session.cancellation.check()?;
        Ok(DecodedWindow{architecture:w.architecture,section,relative,file_offset:w.file_offset,address:w.address,
            requested:length,consumed,rows,stop,section_remaining,next_relative,ndim,ndop,raw:w.bytes})
    }
}
