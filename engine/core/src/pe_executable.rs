//! Conservative file-backed PE executable sections. No loader semantics,
//! relocation, execution, or automatic discovery of instruction boundaries.
use crate::{ReadSession,pe_structure as pe,instruction_route as route};
use std::io::{self,Read,Seek};
pub const MAX_PAGE:usize=4096;
const EXECUTE:u32=0x2000_0000;
const CODE:u32=0x20;
const UNINITIALIZED:u32=0x80;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Region{
    pub section:usize,pub name:[u8;8],pub rva:u32,pub address:u64,
    pub file_offset:u64,pub size:u64,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Exclusion{NotCode,NoFileBackedVirtualBytes}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Rejected{pub section:usize,pub reason:Exclusion}
#[derive(Debug,PartialEq,Eq)]
pub struct Window{
    pub architecture:route::Architecture,pub section:usize,pub rva:u32,
    pub address:u64,pub file_offset:u64,pub bytes:Vec<u8>,pub remaining:u64,
}
pub struct Inspector<R:Read+Seek>{
    session:ReadSession<R>,selection:route::Selection,
    regions:Vec<Region>,rejected:Vec<Rejected>,
}
fn invalid(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::InvalidInput,s)}
fn unsupported(s:&'static str)->io::Error{io::Error::new(io::ErrorKind::Unsupported,s)}
impl<R:Read+Seek> Inspector<R>{
    pub fn open(mut session:ReadSession<R>)->io::Result<Self>{
        let verdict=pe::inspect(&mut session)?;
        let selection=route::select_pe(&verdict).map_err(|_|unsupported("PE structure or architecture unsupported"))?;
        let pe::Verdict::Checked(image)=verdict else{return Err(unsupported("unverified PE"))};
        if image.characteristics&2==0{return Err(unsupported("PE executable image required"))}
        // Reject wraparound of the declared image address space.
        let image_end=image.image_base.checked_add(u64::from(image.image_size))
            .ok_or_else(||invalid("PE image address overflow"))?;
        if image.kind==pe::Kind::Pe32&&image_end>1u64<<32{return Err(invalid("PE32 image address overflow"))}
        let mut regions=Vec::new();let mut rejected=Vec::new();
        for (section,s) in image.sections.iter().enumerate(){
            session.cancellation.check()?;
            if s.characteristics&EXECUTE==0{continue}
            if s.characteristics&CODE==0||s.characteristics&UNINITIALIZED!=0{
                rejected.push(Rejected{section,reason:Exclusion::NotCode});continue
            }
            // Exclude raw alignment padding and virtual zero-fill.
            let size=u64::from(s.raw_size.min(s.virtual_size));
            if size==0{rejected.push(Rejected{section,reason:Exclusion::NoFileBackedVirtualBytes});continue}
            let address=image.image_base.checked_add(u64::from(s.rva)).ok_or_else(||invalid("PE address overflow"))?;
            regions.push(Region{section,name:s.name,rva:s.rva,address,file_offset:u64::from(s.raw_offset),size});
        }
        session.cancellation.check()?;
        Ok(Self{session,selection,regions,rejected})
    }
    pub fn selection(&self)->route::Selection{self.selection}
    pub fn regions(&self)->&[Region]{&self.regions}
    pub fn rejected(&self)->&[Rejected]{&self.rejected}
    pub fn remaining_budget(&self)->u64{self.session.remaining_budget()}
    /// Caller supplies a known instruction boundary. A valid range is not
    /// proof that its bytes are code. No cross-section or implicit padding read.
    pub fn read(&mut self,section:usize,relative:u64,length:usize,state:Option<route::ArmState>)->io::Result<Window>{
        self.session.cancellation.check()?;
        let architecture=route::resolve(self.selection,state).map_err(|_|invalid("ARM state required or conflicting state"))?;
        let r=*self.regions.iter().find(|r|r.section==section).ok_or_else(||invalid("unverified PE region"))?;
        if length==0||length>MAX_PAGE||relative.checked_add(length as u64).is_none_or(|end|end>r.size){
            return Err(invalid("PE executable window bounds"))
        }
        let rva=u32::try_from(u64::from(r.rva)+relative).map_err(|_|invalid("RVA overflow"))?;
        let address=r.address.checked_add(relative).ok_or_else(||invalid("VA overflow"))?;
        let file_offset=r.file_offset.checked_add(relative).ok_or_else(||invalid("file offset overflow"))?;
        let alignment=match architecture{route::Architecture::A32|route::Architecture::A64=>4,route::Architecture::Thumb=>2,_=>1};
        if address%alignment!=0||length as u64%alignment!=0{return Err(invalid("instruction window alignment"))}
        let bytes=self.session.read_window(file_offset,length)?.bytes;
        self.session.cancellation.check()?;
        Ok(Window{architecture,section,rva,address,file_offset,bytes,remaining:r.size-relative-length as u64})
    }
}
