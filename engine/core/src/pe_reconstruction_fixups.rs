//! Restricted PE header fixups after resizing .rsrc, preserving all RVAs.
//! No arbitrary relocation, dependency proof, signing or execution. Reject
//! unhandled file pointers and nonzero checksums; resource tree rebuilding
//! is a separate operation. Candidate passes the existing structural parser.
use crate::{Cancellation,ReadSession,pe_structure as pe,pe_section_reconstruction as sections,binary_reconstruction as binary};
use std::io::{self,Cursor};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Plan(sections::Error),Read(io::ErrorKind),Structure,Unsupported,Directory,Overflow,Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Field{RawOffset(usize),RawSize(usize),VirtualSize(usize),ImageSize,InitializedDataSize,ResourceDirectorySize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Fixup{pub field:Field,pub offset:usize,pub before:u32,pub after:u32}
#[derive(Debug,PartialEq,Eq)]
pub struct Candidate{bytes:Vec<u8>,pub fixups:Vec<Fixup>,pub sections:Vec<sections::SectionPlan>}
impl Candidate{
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn into_bytes(self)->Vec<u8>{self.bytes}
}
fn inspect(b:&[u8])->Result<pe::Image,Error>{
    let mut s=ReadSession::new(Cursor::new(b),b.len() as u64,2*binary::MAX_OUTPUT as u64,Cancellation::default());
    match pe::inspect(&mut s).map_err(|e|Error::Read(e.kind()))?{pe::Verdict::Checked(i)=>Ok(i),_=>Err(Error::Structure)}
}
fn word(b:&[u8],at:usize)->Result<u16,Error>{Ok(u16::from_le_bytes(b.get(at..at.checked_add(2).ok_or(Error::Overflow)?).ok_or(Error::Structure)?.try_into().unwrap()))}
fn dword(b:&[u8],at:usize)->Result<u32,Error>{Ok(u32::from_le_bytes(b.get(at..at.checked_add(4).ok_or(Error::Overflow)?).ok_or(Error::Structure)?.try_into().unwrap()))}
fn fix(b:&mut[u8],out:&mut Vec<Fixup>,field:Field,offset:usize,after:u32)->Result<(),Error>{
    let before=dword(b,offset)?;
    if before!=after{
        b.get_mut(offset..offset+4).ok_or(Error::Structure)?.copy_from_slice(&after.to_le_bytes());
        out.push(Fixup{field,offset,before,after});
    }
    Ok(())
}
fn initialized(image:&pe::Image)->Result<u32,Error>{
    image.sections.iter().filter(|s|s.characteristics&0x40!=0).try_fold(0u32,|n,s|n.checked_add(s.raw_size).ok_or(Error::Overflow))
}
fn overlap(a:(u64,u64),b:(u64,u64))->bool{a.0<b.1&&b.0<a.1}
fn extent(rva:u32,size:u32)->(u64,u64){(u64::from(rva),u64::from(rva)+u64::from(size))}
/// resource_size: Some only for an existing resource directory rooted at
/// the selected section start. The caller provides the rebuilt directory
/// extent (not necessarily the whole payload). None requires no such directory.
/// The resource tree itself is not checked by this header-only engine.
pub fn recalculate(source:&[u8],index:usize,payload:&[u8],resource_size:Option<u32>,output_limit:usize)->Result<Candidate,Error>{
    let plan=sections::plan(source,index,payload,output_limit).map_err(Error::Plan)?;
    let old=inspect(source)?;
    let selected=old.sections.get(index).ok_or(Error::Invariant)?;
    let sp=plan.sections.get(index).ok_or(Error::Invariant)?;
    if selected.characteristics&0x40==0||selected.characteristics&0x80!=0{return Err(Error::Unsupported)}
    let header=dword(source,60)? as usize;
    let opt=header.checked_add(24).ok_or(Error::Overflow)?;
    let table=opt.checked_add(usize::from(word(source,header+20)?)).ok_or(Error::Overflow)?;
    let directory_base=opt+match old.kind{pe::Kind::Pe32=>96,pe::Kind::Pe32Plus=>112};
    // COFF symbol table and section relocation/line-number file pointers
    // are not supported. Do not silently leave stale raw file references.
    if dword(source,header+12)?!=0||dword(source,header+16)?!=0||dword(source,opt+64)?!=0{return Err(Error::Unsupported)}
    for i in 0..old.sections.len(){
        let at=table+i*40;
        if dword(source,at+24)?!=0||dword(source,at+28)?!=0||word(source,at+32)?!=0||word(source,at+34)?!=0{return Err(Error::Unsupported)}
    }
    if dword(source,opt+8)?!=initialized(&old)?{return Err(Error::Unsupported)}
    let before_extent=extent(selected.rva,selected.raw_size.max(selected.virtual_size));
    let after_extent=extent(sp.rva,sp.new_raw_size.max(sp.new_virtual_size));
    if old.entry_rva!=0&&[before_extent,after_extent].iter().any(|&(a,b)|u64::from(old.entry_rva)>=a&&u64::from(old.entry_rva)<b){return Err(Error::Unsupported)}
    let mut expected_dirs=old.directories.clone();
    for (i,d) in old.directories.iter().enumerate(){
        if (d.address==0)!=(d.size==0){return Err(Error::Directory)}
        if d.size==0{continue}
        if i==4||i==6||i==15{return Err(Error::Unsupported)}
        if i==2{
            let n=resource_size.ok_or(Error::Directory)?;
            if d.address!=selected.rva||d.size>selected.raw_size||n<16||n as usize>payload.len(){return Err(Error::Directory)}
            expected_dirs[i].size=n;
        }else{
            let range=extent(d.address,d.size);
            if overlap(range,before_extent)||overlap(range,after_extent){return Err(Error::Directory)}
            // Confirm the entire directory is within one retained file-backed
            // section or the headers. Nested references are deferred to 121E.
            if range.1>u64::from(old.header_size)&&!old.sections.iter().enumerate().any(|(j,s)|{
                let r=extent(s.rva,s.raw_size);j!=index&&range.0>=r.0&&range.1<=r.1
            }){return Err(Error::Directory)}
        }
    }
    if resource_size.is_some()&&!old.directories.get(2).is_some_and(|d|d.size!=0){return Err(Error::Directory)}
    let old_init=initialized(&old)?;
    let new_init=old_init.checked_sub(selected.raw_size).and_then(|v|v.checked_add(sp.new_raw_size)).ok_or(Error::Overflow)?;
    let mut bytes=plan.raw_candidate().bytes().to_vec();
    let mut fixups=Vec::new();
    for s in &plan.sections{
        let at=table+s.index*40;
        fix(&mut bytes,&mut fixups,Field::VirtualSize(s.index),at+8,s.new_virtual_size)?;
        fix(&mut bytes,&mut fixups,Field::RawSize(s.index),at+16,s.new_raw_size)?;
        fix(&mut bytes,&mut fixups,Field::RawOffset(s.index),at+20,s.new_raw_offset)?;
    }
    fix(&mut bytes,&mut fixups,Field::ImageSize,opt+56,plan.new_image_size)?;
    fix(&mut bytes,&mut fixups,Field::InitializedDataSize,opt+8,new_init)?;
    if let Some(n)=resource_size{fix(&mut bytes,&mut fixups,Field::ResourceDirectorySize,directory_base+2*8+4,n)?;}
    let mut expected=old;
    expected.image_size=plan.new_image_size;
    expected.directories=expected_dirs;
    for s in &plan.sections{
        let q=&mut expected.sections[s.index];q.raw_offset=s.new_raw_offset;q.raw_size=s.new_raw_size;q.virtual_size=s.new_virtual_size;
    }
    let parsed=inspect(&bytes)?;
    if parsed!=expected||initialized(&parsed)?!=new_init{return Err(Error::Invariant)}
    // Only the explicitly listed header fields may differ from raw splice.
    let raw=plan.raw_candidate().bytes();
    let mut restored=bytes[..parsed.header_size as usize].to_vec();
    for f in &fixups{restored[f.offset..f.offset+4].copy_from_slice(&f.before.to_le_bytes());}
    if restored!=raw[..parsed.header_size as usize]||bytes[parsed.header_size as usize..]!=raw[parsed.header_size as usize..]{return Err(Error::Invariant)}
    Ok(Candidate{bytes,fixups,sections:plan.sections})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut[u8],i:usize,v:u16){b[i..i+2].copy_from_slice(&v.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,v:u32){b[i..i+4].copy_from_slice(&v.to_le_bytes())}
    fn fixture(raw:u32,plus:bool)->Vec<u8>{
        let mut b=vec![0;(0x400+raw) as usize];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,if plus{0x8664}else{0x14c});w(&mut b,0x86,2);
        let opt_len=if plus{240}else{224};w(&mut b,0x94,opt_len as u16);
        let o=0x98;w(&mut b,o,if plus{0x20b}else{0x10b});d(&mut b,o+8,raw+0x200);
        d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);d(&mut b,o+56,0x4000);d(&mut b,o+60,0x200);
        d(&mut b,o+if plus{108}else{92},16);
        let s=o+opt_len;b[s..s+5].copy_from_slice(b".rsrc");d(&mut b,s+8,raw);d(&mut b,s+12,0x1000);
        d(&mut b,s+16,raw);d(&mut b,s+20,0x200);d(&mut b,s+36,0x40000040);
        let s=s+40;b[s..s+5].copy_from_slice(b".data");d(&mut b,s+8,0x200);d(&mut b,s+12,0x3000);
        d(&mut b,s+16,0x200);d(&mut b,s+20,0x200+raw);d(&mut b,s+36,0xc0000040);
        b[0x200..(0x200+raw) as usize].fill(0x11);b[(0x200+raw) as usize..].fill(0x22);b
    }
    #[test]fn expand_and_reparse_pe32_and_plus(){
        for plus in [false,true]{
            let b=fixture(0x200,plus);let c=recalculate(&b,0,&vec![0xab;513],None,8192).unwrap();
            let p=inspect(c.bytes()).unwrap();
            assert_eq!(p.sections[0].raw_size,1024);assert_eq!(p.sections[0].virtual_size,513);
            assert_eq!(p.sections[1].raw_offset,0x600);assert_eq!(p.sections[1].rva,0x3000);
            assert_eq!(p.map_rva(0x3000),pe::Mapping::FileOffset(0x600));assert_eq!(&c.bytes()[0x600..],&b[0x400..]);
            assert_eq!(dword(c.bytes(),0xa0).unwrap(),1536);
            assert_eq!(c.fixups.len(),4);
        }
    }
    #[test]fn shrink_and_preserve_rvas(){
        let b=fixture(0x400,false);let c=recalculate(&b,0,&[9;10],None,8192).unwrap();
        let p=inspect(c.bytes()).unwrap();assert_eq!(p.sections[1].raw_offset,0x400);assert_eq!(p.sections[1].rva,0x3000);
        assert_eq!(c.bytes().len(),0x600);assert_eq!(dword(c.bytes(),0xa0).unwrap(),1024);
    }
    #[test]fn explicit_resource_directory_size(){
        let mut b=fixture(0x200,false);d(&mut b,0x98+112,0x1000);d(&mut b,0x98+116,32);
        let c=recalculate(&b,0,&[0;513],Some(48),8192).unwrap();
        assert_eq!(inspect(c.bytes()).unwrap().directories[2].size,48);
        assert!(c.fixups.iter().any(|x|x.field==Field::ResourceDirectorySize));
        assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Directory));
        assert_eq!(recalculate(&b,0,&[0;513],Some(514),8192),Err(Error::Directory));
    }
    #[test]fn unhandled_file_pointers_rejected(){
        for at in [0x80+12,0x80+16,0x98+64,0x98+224+24,0x98+224+28]{
            let mut b=fixture(0x200,false);d(&mut b,at,1);
            assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Unsupported));
        }
    }
    #[test]fn debug_directory_and_overlapping_rva_rejected(){
        let mut b=fixture(0x200,false);d(&mut b,0x98+96+6*8,0x3000);d(&mut b,0x98+100+6*8,28);
        assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Unsupported));
        let mut b=fixture(0x200,false);d(&mut b,0x98+104,0x1000);d(&mut b,0x98+108,16);
        assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Directory));
    }
    #[test]fn unaffected_directory_rva_maps_to_shifted_bytes(){
        let mut b=fixture(0x200,false);d(&mut b,0x98+104,0x3000);d(&mut b,0x98+108,16);
        let c=recalculate(&b,0,&[0;513],None,8192).unwrap();
        let p=inspect(c.bytes()).unwrap();assert_eq!(p.directories[1],pe::Directory{address:0x3000,size:16});
        assert_eq!(p.map_rva(0x3000),pe::Mapping::FileOffset(0x600));
    }
    #[test]fn entry_inside_resource_and_bad_aggregate_rejected(){
        let mut b=fixture(0x200,false);d(&mut b,0x98+16,0x1000);
        assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Unsupported));
        let mut b=fixture(0x200,false);d(&mut b,0x98+8,0);
        assert_eq!(recalculate(&b,0,&[0;513],None,8192),Err(Error::Unsupported));
    }
    #[test]fn no_change_preserves_exact_source(){
        let b=fixture(0x200,false);let c=recalculate(&b,0,&[0x11;512],None,8192).unwrap();
        assert_eq!(c.bytes(),b.as_slice());assert!(c.fixups.is_empty());
    }
}
