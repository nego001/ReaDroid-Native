//! Bounded mapping of declared function symbols to file-backed executable regions.
//! A mapped symbol is a candidate navigation location, not a verified instruction
//! boundary or proof that a function is reachable. No imports/exports/PDB lookup.
use crate::{Cancellation,ReadSession,unified_executable as u,elf_symbols as es,pe_symbols as ps,instruction_route as route};
use std::io::{self,Cursor};
pub const MAX_INPUT:usize=8*1024*1024;
pub const MAX_PAGE:usize=128;
const BUDGET:u64=512*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Source{Elf{table:usize,index:u64},Coff{record:u64}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Name{Absent,Bytes(Vec<u8>),TooLong}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Exclusion{NotFunction,UndefinedOrSpecial,NonExecutableSection,OutsideRegion,ExtentOutsideRegion,ArmStateUnresolved,Unaligned}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Location{
    pub section:u::SectionId,pub relative:u64,pub file_offset:u64,pub coordinates:u::Coordinates,
    /// None means no verified function extent, not zero bytes of code.
    pub declared_size:Option<u64>,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Mapping{Candidate(Location),Rejected(Exclusion)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Entry{pub source:Source,pub name:Name,pub raw_value:u64,pub mapping:Mapping}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ElfTable{pub section:usize,pub dynamic:bool}
#[derive(Debug,PartialEq,Eq)]
pub struct Page{pub entries:Vec<Entry>,pub total:u64,pub next:Option<u64>}
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid symbol navigation request")}
fn session<'a>(b:&'a[u8],c:&Cancellation)->ReadSession<Cursor<&'a[u8]>>{
    ReadSession::new(Cursor::new(b),b.len() as u64,BUDGET,c.clone())
}
pub struct Inspector<'a>{
    catalog:u::Catalog,
    backend:Backend<'a>,
    cancellation:Cancellation,
}
enum Backend<'a>{Elf(es::Inspector<Cursor<&'a[u8]>>),Pe(ps::Inspector<Cursor<&'a[u8]>>)}
fn map(c:&u::Catalog,id:u::SectionId,value:u64,size:Option<u64>,absolute:bool)->Mapping{
    use Exclusion::*;
    let Some(r)=c.regions.iter().find(|r|r.id==id) else{return Mapping::Rejected(NonExecutableSection)};
    // Do not guess ARM/Thumb state from a symbol's raw value.
    if c.selection==route::Selection::ArmStateRequired{return Mapping::Rejected(ArmStateUnresolved)}
    let Some(relative)=(if absolute{value.checked_sub(r.coordinates.address())}else{Some(value)}) else{return Mapping::Rejected(OutsideRegion)};
    if relative>=r.size{return Mapping::Rejected(OutsideRegion)}
    if size.is_some_and(|n|n>r.size-relative){return Mapping::Rejected(ExtentOutsideRegion)}
    let address=r.coordinates.address()+relative;
    let align=match c.selection{route::Selection::Exact(route::Architecture::A64|route::Architecture::A32)=>4,route::Selection::Exact(route::Architecture::Thumb)=>2,_=>1};
    if address%align!=0{return Mapping::Rejected(Unaligned)}
    let coordinates=match r.coordinates{
        u::Coordinates::Elf{..}=>u::Coordinates::Elf{virtual_address:address},
        u::Coordinates::Pe{rva,..}=>u::Coordinates::Pe{rva:rva+relative as u32,preferred_va:address},
    };
    Mapping::Candidate(Location{section:id,relative,file_offset:r.file_offset+relative,coordinates,declared_size:size})
}
impl<'a> Inspector<'a>{
    /// Both parsers borrow the same immutable snapshot. Independent fixed
    /// budgets bound all structural and symbol reads to <= 1 MiB total.
    pub fn open(input:&'a[u8],cancellation:Cancellation)->io::Result<Self>{
        if input.is_empty()||input.len()>MAX_INPUT{return Err(invalid())}
        let x=u::Inspector::open(session(input,&cancellation))?;
        let catalog=x.catalog().clone();
        let backend=match catalog.format{
            u::Format::Elf=>Backend::Elf(es::Inspector::open(session(input,&cancellation))?),
            u::Format::Pe=>Backend::Pe(ps::Inspector::open(session(input,&cancellation))?),
        };
        Ok(Self{catalog,backend,cancellation})
    }
    pub fn catalog(&self)->&u::Catalog{&self.catalog}
    pub fn elf_tables(&self)->io::Result<Vec<ElfTable>>{
        self.cancellation.check()?;
        let Backend::Elf(x)=&self.backend else{return Err(invalid())};
        Ok(x.image().sections.iter().enumerate().filter(|(_,s)|matches!(s.kind,2|11))
            .map(|(section,s)|ElfTable{section,dynamic:s.kind==11}).collect())
    }
    pub fn elf_page(&mut self,table:usize,start:u64,limit:usize)->io::Result<Page>{
        self.cancellation.check()?;
        let Backend::Elf(x)=&mut self.backend else{return Err(invalid())};
        let p=x.symbols(table,start,limit)?;
        let entries=p.entries.into_iter().map(|s|{
            let mapping=if s.kind!=2{Mapping::Rejected(Exclusion::NotFunction)}
                else if let es::SectionRef::Index(index)=s.section{
                    map(&self.catalog,u::SectionId::Elf(index as usize),s.value,(s.size!=0).then_some(s.size),true)
                }else{Mapping::Rejected(Exclusion::UndefinedOrSpecial)};
            Entry{source:Source::Elf{table,index:s.index},raw_value:s.value,
                name:match s.name{es::Name::Absent=>Name::Absent,es::Name::Bytes(b)=>Name::Bytes(b),es::Name::TooLong=>Name::TooLong},mapping}
        }).collect();
        self.cancellation.check()?;
        Ok(Page{entries,total:p.total,next:p.next})
    }
    /// Sequential COFF traversal preserves auxiliary-record boundaries.
    pub fn coff_next(&mut self,limit:usize)->io::Result<Page>{
        self.cancellation.check()?;
        let Backend::Pe(x)=&mut self.backend else{return Err(invalid())};
        let p=x.next(limit)?;
        let entries=p.entries.into_iter().map(|s|{
            let mapping=if s.type_code&0x30!=0x20{Mapping::Rejected(Exclusion::NotFunction)}
                else if let ps::SectionRef::Index(index)=s.section{
                    map(&self.catalog,u::SectionId::Pe(index as usize-1),u64::from(s.value),None,false)
                }else{Mapping::Rejected(Exclusion::UndefinedOrSpecial)};
            Entry{source:Source::Coff{record:s.record_index},raw_value:u64::from(s.value),
                name:match s.name{ps::Name::Bytes(b)=>Name::Bytes(b),ps::Name::TooLong=>Name::TooLong},mapping}
        }).collect();
        Ok(Page{entries,total:p.raw_total,next:p.next_record})
    }
}
