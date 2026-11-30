//! Read-only facade over the verified ELF and PE executable-region engines.
//! Format is detected from signature, then independently structurally checked.
//! No fallback after a malformed header and no execution or relocation.
use crate::{ReadSession,elf_executable as elf,pe_executable as pe,instruction_route as route};
use std::io::{self,Read,Seek};
pub use crate::executable_window::WindowStop;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Format{Elf,Pe}
/// Section identities include their format; PE indices are zero-based,
/// ELF uses the original section table index (zero is reserved).
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SectionId{Elf(usize),Pe(usize)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Coordinates{
    Elf{virtual_address:u64},
    Pe{rva:u32,preferred_va:u64},
}
impl Coordinates{
    pub fn address(self)->u64{match self{Self::Elf{virtual_address}=>virtual_address,Self::Pe{preferred_va,..}=>preferred_va}}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Region{
    pub id:SectionId,pub name:Option<[u8;8]>,pub coordinates:Coordinates,
    pub file_offset:u64,pub size:u64,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Exclusion{Elf(elf::Exclusion),Pe(pe::Exclusion)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Rejected{pub id:SectionId,pub reason:Exclusion}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Catalog{
    pub format:Format,pub selection:route::Selection,
    pub regions:Vec<Region>,pub rejected:Vec<Rejected>,
}
enum Backend<R:Read+Seek>{Elf(elf::Inspector<R>),Pe(pe::Inspector<R>)}
pub struct Inspector<R:Read+Seek>{backend:Backend<R>,catalog:Catalog}
#[derive(Debug,PartialEq,Eq)]
pub enum DecodedWindow{Elf(elf::DecodedWindow),Pe(pe::DecodedWindow)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Summary{
    pub id:SectionId,pub architecture:route::Architecture,pub coordinates:Coordinates,
    pub relative:u64,pub file_offset:u64,pub requested:usize,pub consumed:usize,
    pub rows:usize,pub stop:WindowStop,pub section_remaining:u64,pub next_relative:Option<u64>,
}
impl DecodedWindow{
    pub fn summary(&self)->Summary{
        match self{
            Self::Elf(w)=>Summary{id:SectionId::Elf(w.section),architecture:w.architecture,
                coordinates:Coordinates::Elf{virtual_address:w.address},relative:w.relative,file_offset:w.file_offset,
                requested:w.requested,consumed:w.consumed,rows:w.rows,stop:w.stop,
                section_remaining:w.section_remaining,next_relative:w.next_relative},
            Self::Pe(w)=>Summary{id:SectionId::Pe(w.section),architecture:w.architecture,
                coordinates:Coordinates::Pe{rva:w.rva,preferred_va:w.address},relative:w.relative,file_offset:w.file_offset,
                requested:w.requested,consumed:w.consumed,rows:w.rows,stop:w.stop,
                section_remaining:w.section_remaining,next_relative:w.next_relative},
        }
    }
    pub fn raw(&self)->&[u8]{match self{Self::Elf(w)=>w.raw(),Self::Pe(w)=>w.raw()}}
    pub fn metadata(&self)->&[u8]{match self{Self::Elf(w)=>w.metadata(),Self::Pe(w)=>w.metadata()}}
    pub fn operands(&self)->&[u8]{match self{Self::Elf(w)=>w.operands(),Self::Pe(w)=>w.operands()}}
}
impl<R:Read+Seek> Inspector<R>{
    pub fn open(mut session:ReadSession<R>)->io::Result<Self>{
        // Charge the signature probe to the same cumulative read budget.
        let prefix=session.read_window(0,4)?.bytes;
        let (backend,catalog)=if prefix==b"\x7fELF"{
            let x=elf::Inspector::open(session)?;
            let c=Catalog{format:Format::Elf,selection:x.selection(),
                regions:x.regions().iter().map(|r|Region{id:SectionId::Elf(r.section),name:None,
                    coordinates:Coordinates::Elf{virtual_address:r.address},file_offset:r.file_offset,size:r.size}).collect(),
                rejected:x.rejected().iter().map(|r|Rejected{id:SectionId::Elf(r.section),reason:Exclusion::Elf(r.reason)}).collect()};
            (Backend::Elf(x),c)
        }else if prefix.starts_with(b"MZ"){
            let x=pe::Inspector::open(session)?;
            let c=Catalog{format:Format::Pe,selection:x.selection(),
                regions:x.regions().iter().map(|r|Region{id:SectionId::Pe(r.section),name:Some(r.name),
                    coordinates:Coordinates::Pe{rva:r.rva,preferred_va:r.address},file_offset:r.file_offset,size:r.size}).collect(),
                rejected:x.rejected().iter().map(|r|Rejected{id:SectionId::Pe(r.section),reason:Exclusion::Pe(r.reason)}).collect()};
            (Backend::Pe(x),c)
        }else{return Err(io::Error::new(io::ErrorKind::Unsupported,"unknown executable format"))};
        Ok(Self{backend,catalog})
    }
    pub fn catalog(&self)->&Catalog{&self.catalog}
    pub fn remaining_budget(&self)->u64{match &self.backend{Backend::Elf(x)=>x.remaining_budget(),Backend::Pe(x)=>x.remaining_budget()}}
    /// A complete page yields at most a candidate continuation. Caller must
    /// establish instruction boundaries and ARM state independently.
    pub fn decode_window(&mut self,id:SectionId,relative:u64,length:usize,state:Option<route::ArmState>)->io::Result<DecodedWindow>{
        match (&mut self.backend,id){
            (Backend::Elf(x),SectionId::Elf(s))=>x.decode_window(s,relative,length,state).map(DecodedWindow::Elf),
            (Backend::Pe(x),SectionId::Pe(s))=>x.decode_window(s,relative,length,state).map(DecodedWindow::Pe),
            _=>Err(io::Error::new(io::ErrorKind::InvalidInput,"section belongs to a different executable format")),
        }
    }
}
