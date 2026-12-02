//! Bounded PE resource directory inventory. No payload decoding, extraction,
//! execution or mutation. Only the conventional type/name/language hierarchy.
use crate::{ReadSession,pe_structure as pe};
use std::{io::{self,Read,Seek},collections::BTreeSet};
pub const MAX_DIRECTORY_BYTES:usize=1024*1024;
pub const MAX_ENTRIES:usize=16384;
pub const MAX_NAME_UNITS:usize=256;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Issue{DirectoryBounds,Mapping,Depth,CycleOrAlias,Duplicate,Identifier,PayloadBounds}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Unsupported{Pe(pe::Unsupported),DirectoryBudget,EntryBudget,NameBudget}
#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord)]
pub enum Identifier{Id(u16),Name(Vec<u16>)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Kind{Cursor,Bitmap,Icon,Menu,Dialog,StringTable,FontDirectory,Font,Accelerator,RawData,MessageTable,GroupCursor,GroupIcon,Version,Manifest,Other}
fn kind(id:&Identifier)->Kind{
    use Kind::*;
    match id{Identifier::Id(n)=>match n{
        1=>Cursor,2=>Bitmap,3=>Icon,4=>Menu,5=>Dialog,6=>StringTable,7=>FontDirectory,8=>Font,
        9=>Accelerator,10=>RawData,11=>MessageTable,12=>GroupCursor,14=>GroupIcon,16=>Version,24=>Manifest,_=>Other
    },_=>Other}
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Resource{
    pub resource_type:Identifier,pub name:Identifier,pub language:Identifier,pub kind:Kind,
    pub data_rva:u32,pub file_offset:u64,pub size:u32,pub code_page:u32,
}
#[derive(Debug,PartialEq,Eq)]
pub enum Report{Absent,Checked(Vec<Resource>),Malformed(Issue),MalformedPe(pe::Issue),Unsupported(Unsupported)}
enum Fault{Malformed(Issue),Unsupported(Unsupported)}
impl From<Issue> for Fault{fn from(i:Issue)->Self{Self::Malformed(i)}}
fn range(b:&[u8],offset:u32,len:usize)->Result<&[u8],Issue>{
    let start=usize::try_from(offset).map_err(|_|Issue::DirectoryBounds)?;
    let end=start.checked_add(len).ok_or(Issue::DirectoryBounds)?;
    b.get(start..end).ok_or(Issue::DirectoryBounds)
}
fn u16le(b:&[u8],i:usize)->u16{u16::from_le_bytes([b[i],b[i+1]])}
fn u32le(b:&[u8],i:usize)->u32{u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
// Prove the whole range is file-backed by one checked raw extent. Do not
// infer contiguity merely from the first and last byte mapping.
fn file_range(image:&pe::Image,rva:u32,size:u32,length:u64)->Option<u64>{
    let start=u64::from(rva);
    let end=start.checked_add(u64::from(size))?;
    if start>=u64::from(image.image_size)||end>u64::from(image.image_size){return None}
    for section in &image.sections{
        let base=u64::from(section.rva);
        let raw_end=base+u64::from(section.raw_size);
        if start>=base&&start<raw_end&&end<=raw_end{
            let offset=u64::from(section.raw_offset)+start-base;
            if offset.checked_add(u64::from(size))?<=length&&image.map_rva(rva)==pe::Mapping::FileOffset(offset){return Some(offset)}
        }
    }
    None
}
struct Walker<'a>{bytes:&'a[u8],image:&'a pe::Image,length:u64,visited:BTreeSet<u32>,entries:usize,resources:Vec<Resource>,metadata:Vec<(u32,usize)>,records:Vec<u32>}
impl Walker<'_>{
    fn identifier(&mut self,raw:u32)->Result<Identifier,Fault>{
        if raw&0x80000000==0{
            if raw>0xffff{return Err(Issue::Identifier.into())}
            return Ok(Identifier::Id(raw as u16))
        }
        let offset=raw&0x7fffffff;
        let n=u16le(range(self.bytes,offset,2)?,0) as usize;
        if n==0{return Err(Issue::Identifier.into())}
        if n>MAX_NAME_UNITS{return Err(Fault::Unsupported(Unsupported::NameBudget))}
        let data=range(self.bytes,offset.checked_add(2).ok_or(Issue::DirectoryBounds)?,n*2)?;
        // Preserve exact UTF-16 code units; no lossy normalization or file paths.
        let name=Identifier::Name(data.chunks_exact(2).map(|x|u16le(x,0)).collect());
        self.metadata.push((offset,2+n*2));Ok(name)
    }
    fn walk(&mut self,offset:u32,path:&mut Vec<Identifier>)->Result<(),Fault>{
        if path.len()>2{return Err(Issue::Depth.into())}
        if !self.visited.insert(offset){return Err(Issue::CycleOrAlias.into())}
        let header=range(self.bytes,offset,16)?;
        let named=usize::from(u16le(header,12));
        let count=named+usize::from(u16le(header,14));
        self.entries=self.entries.checked_add(count).ok_or(Fault::Unsupported(Unsupported::EntryBudget))?;
        if self.entries>MAX_ENTRIES{return Err(Fault::Unsupported(Unsupported::EntryBudget))}
        let start=offset.checked_add(16).ok_or(Issue::DirectoryBounds)?;
        range(self.bytes,start,count*8)?;
        self.metadata.push((offset,16+count*8));
        let mut seen=BTreeSet::new();
        for i in 0..count{
            let row=range(self.bytes,start.checked_add((i*8) as u32).ok_or(Issue::DirectoryBounds)?,8)?;
            let name=u32le(row,0);let target=u32le(row,4);
            if (name&0x80000000!=0)!=(i<named){return Err(Issue::Identifier.into())}
            let id=self.identifier(name)?;
            if !seen.insert(id.clone()){return Err(Issue::Duplicate.into())}
            path.push(id);
            if target&0x80000000!=0{
                self.walk(target&0x7fffffff,path)?;
            }else{
                if path.len()!=3{return Err(Issue::Depth.into())}
                let d=range(self.bytes,target,16)?;
                let rva=u32le(d,0);let size=u32le(d,4);let code_page=u32le(d,8);
                self.metadata.push((target,16));
                self.records.push(target);
                let file_offset=file_range(self.image,rva,size,self.length).ok_or(Issue::PayloadBounds)?;
                self.resources.push(Resource{resource_type:path[0].clone(),name:path[1].clone(),language:path[2].clone(),
                    kind:kind(&path[0]),data_rva:rva,file_offset,size,code_page});
            }
            path.pop();
        }
        Ok(())
    }
}
pub fn inspect<R:Read+Seek>(s:&mut ReadSession<R>)->io::Result<Report>{
    inspect_with_metadata(s,&mut Vec::new())
}
/// Internal exact byte ranges of visited directory headers, rows, names and data records.
/// Only populated when the inventory is checked; half-open file extents.
pub(crate) fn inspect_with_metadata<R:Read+Seek>(s:&mut ReadSession<R>,metadata:&mut Vec<(u64,u64)>)->io::Result<Report>{
    inspect_with_records(s,metadata,&mut Vec::new())
}
/// Data-entry file offsets in exactly the same order as Checked resources.
pub(crate) fn inspect_with_records<R:Read+Seek>(s:&mut ReadSession<R>,metadata:&mut Vec<(u64,u64)>,records:&mut Vec<u64>)->io::Result<Report>{
    metadata.clear();records.clear();
    let image=match pe::inspect(s)?{
        pe::Verdict::Checked(i)=>i,
        pe::Verdict::Malformed(i)=>return Ok(Report::MalformedPe(i)),
        pe::Verdict::Unsupported(i)=>return Ok(Report::Unsupported(Unsupported::Pe(i))),
    };
    let Some(dir)=image.directories.get(2)else{return Ok(Report::Absent)};
    if dir.address==0&&dir.size==0{return Ok(Report::Absent)}
    if dir.address==0||dir.size<16{return Ok(Report::Malformed(Issue::DirectoryBounds))}
    if u64::from(dir.size)>MAX_DIRECTORY_BYTES as u64{return Ok(Report::Unsupported(Unsupported::DirectoryBudget))}
    let Some(offset)=file_range(&image,dir.address,dir.size,s.len())else{return Ok(Report::Malformed(Issue::Mapping))};
    let bytes=s.read_window(offset,dir.size as usize)?.bytes;
    let mut walker=Walker{bytes:&bytes,image:&image,length:s.len(),visited:BTreeSet::new(),entries:0,resources:Vec::new(),metadata:Vec::new(),records:Vec::new()};
    let result=walker.walk(0,&mut Vec::new());
    s.cancellation.check()?;
    Ok(match result{
        Ok(())=>{
            metadata.extend(walker.metadata.iter().map(|&(at,n)|{let start=offset+u64::from(at);(start,start+n as u64)}));
            records.extend(walker.records.iter().map(|&at|offset+u64::from(at)));
            Report::Checked(walker.resources)
        },
        Err(Fault::Malformed(i))=>Report::Malformed(i),
        Err(Fault::Unsupported(i))=>Report::Unsupported(i),
    })
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Cancellation;
    use std::io::Cursor;
    fn put16(b:&mut[u8],o:usize,v:u16){b[o..o+2].copy_from_slice(&v.to_le_bytes())}
    fn put32(b:&mut[u8],o:usize,v:u32){b[o..o+4].copy_from_slice(&v.to_le_bytes())}
    fn fixture()->Vec<u8>{
        let mut b=vec![0;0x600];b[..2].copy_from_slice(b"MZ");put32(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b,0x84,0x14c);put16(&mut b,0x86,1);put16(&mut b,0x94,224);
        let o=0x98;put16(&mut b,o,0x10b);put32(&mut b,o+28,0x400000);
        put32(&mut b,o+32,0x1000);put32(&mut b,o+36,0x200);
        put32(&mut b,o+56,0x2000);put32(&mut b,o+60,0x200);put32(&mut b,o+92,16);
        put32(&mut b,o+112,0x1000);put32(&mut b,o+116,0x100);
        let sec=o+224;b[sec..sec+5].copy_from_slice(b".rsrc");
        put32(&mut b,sec+8,0x400);put32(&mut b,sec+12,0x1000);
        put32(&mut b,sec+16,0x400);put32(&mut b,sec+20,0x200);
        let r=0x200;
        for (at,id,target) in [(0,6,0x80000018),(24,1,0x80000030),(48,1033,72)]{
            put16(&mut b,r+at+14,1);put32(&mut b,r+at+16,id);put32(&mut b,r+at+20,target);
        }
        put32(&mut b,r+72,0x1200);put32(&mut b,r+76,16);put32(&mut b,r+80,1200);
        b
    }
    fn check(b:Vec<u8>)->Report{let n=b.len() as u64;inspect(&mut ReadSession::new(Cursor::new(b),n,4096,Cancellation::default())).unwrap()}
    #[test]fn real_pe_layout_identifies_string_table_extent(){
        let Report::Checked(r)=check(fixture())else{panic!("resource")};
        assert_eq!(r,vec![Resource{resource_type:Identifier::Id(6),name:Identifier::Id(1),language:Identifier::Id(1033),
            kind:Kind::StringTable,data_rva:0x1200,file_offset:0x400,size:16,code_page:1200}]);
    }
    #[test]fn absent_directory_is_explicit(){
        let mut b=fixture();put32(&mut b,0x98+112,0);put32(&mut b,0x98+116,0);assert_eq!(check(b),Report::Absent);
    }
    #[test]fn names_preserve_utf16_units(){
        let mut b=fixture();put16(&mut b,0x200+24+12,1);put16(&mut b,0x200+24+14,0);
        put32(&mut b,0x200+24+16,0x80000060);put16(&mut b,0x260,2);put16(&mut b,0x262,0x41);put16(&mut b,0x264,0xd800);
        let Report::Checked(r)=check(b)else{panic!("name")};assert_eq!(r[0].name,Identifier::Name(vec![0x41,0xd800]));
    }
    #[test]fn cycles_and_early_leaves_rejected(){
        let mut b=fixture();put32(&mut b,0x214,0x80000000);assert_eq!(check(b),Report::Malformed(Issue::CycleOrAlias));
        let mut b=fixture();put32(&mut b,0x214,72);assert_eq!(check(b),Report::Malformed(Issue::Depth));
    }
    #[test]fn resource_payload_cannot_cross_raw_extent(){
        let mut b=fixture();put32(&mut b,0x248,0x13f8);assert_eq!(check(b),Report::Malformed(Issue::PayloadBounds));
    }
    #[test]fn directory_budget_and_invalid_offsets(){
        let mut b=fixture();put32(&mut b,0x98+116,MAX_DIRECTORY_BYTES as u32+1);
        assert_eq!(check(b),Report::Unsupported(Unsupported::DirectoryBudget));
        let mut b=fixture();put32(&mut b,0x214,0x800000ff);assert_eq!(check(b),Report::Malformed(Issue::DirectoryBounds));
    }
    #[test]fn duplicate_sibling_names_fail_closed(){
        let mut b=fixture();put16(&mut b,0x20e,2);
        // Move the first child directory to 0x90 to free space for the second entry.
        b.copy_within(0x218..0x230,0x290);
        put32(&mut b,0x214,0x80000090);put32(&mut b,0x218,6);put32(&mut b,0x21c,0x80000090);
        assert_eq!(check(b),Report::Malformed(Issue::Duplicate));
    }
    #[test]fn read_budget_and_cancellation_propagate(){
        let b=fixture();let n=b.len() as u64;
        assert!(inspect(&mut ReadSession::new(Cursor::new(b.clone()),n,64,Cancellation::default())).is_err());
        let c=Cancellation::default();c.cancel();assert_eq!(inspect(&mut ReadSession::new(Cursor::new(b),n,4096,c)).unwrap_err().kind(),io::ErrorKind::Interrupted);
    }
}
