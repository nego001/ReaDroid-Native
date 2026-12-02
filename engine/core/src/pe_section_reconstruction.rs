//! PE section reconstruction planning, prior to header/address fixups.
//! The raw candidate is deliberately NOT a validated PE or runnable file.
//! Initial scope: resize one non-executable, file-backed .rsrc section,
//! preserving all other bytes and RVAs. No writes, signing or execution.
use crate::{Cancellation,ReadSession,pe_structure as pe,binary_reconstruction as binary};
use std::io::{self,Cursor};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Read(io::ErrorKind),Structure,Section,Alignment,Empty,VirtualOverlap,Overflow,Unsupported,Rebuild(binary::Error),Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct SectionPlan{
    pub index:usize,pub name:[u8;8],pub rva:u32,
    pub old_raw_offset:u32,pub new_raw_offset:u32,pub old_raw_size:u32,pub new_raw_size:u32,
    pub old_virtual_size:u32,pub new_virtual_size:u32,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Plan{
    candidate:binary::Candidate,
    pub selected:usize,pub sections:Vec<SectionPlan>,pub new_image_size:u32,
    pub file_alignment:u32,pub section_alignment:u32,
}
impl Plan{
    /// Intermediate raw splice only; header fields are still the original.
    pub fn raw_candidate(&self)->&binary::Candidate{&self.candidate}
}
fn align(value:u64,alignment:u32)->Result<u64,Error>{
    let a=u64::from(alignment);
    if a==0||!a.is_power_of_two(){return Err(Error::Alignment)}
    value.checked_add(a-1).map(|v|v&!(a-1)).ok_or(Error::Overflow)
}
fn u32_checked(v:u64)->Result<u32,Error>{u32::try_from(v).map_err(|_|Error::Overflow)}
pub fn plan(source:&[u8],index:usize,payload:&[u8],output_limit:usize)->Result<Plan,Error>{
    if source.len()>binary::MAX_SOURCE||payload.len()>binary::MAX_EDIT_BYTES||output_limit>binary::MAX_OUTPUT{return Err(Error::Budget)}
    if payload.is_empty(){return Err(Error::Empty)}
    let mut session=ReadSession::new(Cursor::new(source),source.len() as u64,2*binary::MAX_SOURCE as u64,Cancellation::default());
    let image=match pe::inspect(&mut session).map_err(|e|Error::Read(e.kind()))?{
        pe::Verdict::Checked(i)=>i,_=>return Err(Error::Structure),
    };
    let selected=image.sections.get(index).ok_or(Error::Section)?;
    if selected.name!=*b".rsrc\0\0\0"||selected.raw_size==0||selected.characteristics&0x20000020!=0{return Err(Error::Unsupported)}
    // Restrict to standard file/section alignment; low-alignment images,
    // certificates and trailing overlays are deferred to format adapters.
    let fa=image.file_alignment;let sa=image.section_alignment;
    if !(512..=65536).contains(&fa)||!fa.is_power_of_two()||!sa.is_power_of_two()||sa<fa||sa<4096||
        image.header_size%fa!=0||image.image_size%sa!=0{return Err(Error::Alignment)}
    if image.directories.get(4).is_some_and(|d|d.address!=0||d.size!=0){return Err(Error::Unsupported)}
    let last=image.sections.iter().filter(|s|s.raw_size!=0).map(|s|u64::from(s.raw_offset)+u64::from(s.raw_size)).max().ok_or(Error::Section)?;
    if last!=source.len() as u64{return Err(Error::Unsupported)}
    let old_start=u64::from(selected.raw_offset);
    let old_end=old_start+u64::from(selected.raw_size);
    let new_size=align(payload.len() as u64,fa)?;
    if new_size>binary::MAX_EDIT_BYTES as u64||u64::from(selected.raw_size)>binary::MAX_EDIT_BYTES as u64{return Err(Error::Budget)}
    let delta=new_size as i64-i64::from(selected.raw_size);
    let mut sections=Vec::with_capacity(image.sections.len());
    let mut virtual_ranges=Vec::new();
    let mut image_end=align(u64::from(image.header_size),sa)?;
    for (i,s) in image.sections.iter().enumerate(){
        if s.rva%sa!=0||(s.raw_size!=0&&(s.raw_offset%fa!=0||s.raw_size%fa!=0)){return Err(Error::Alignment)}
        if s.raw_size==0&&s.raw_offset!=0{return Err(Error::Unsupported)}
        let raw=if i==index{u32_checked(new_size)?}else{s.raw_size};
        let virtual_size=if i==index{u32_checked(payload.len() as u64)?}else{s.virtual_size};
        let offset=if i!=index&&s.raw_size!=0&&u64::from(s.raw_offset)>=old_end{
            u32::try_from(i64::from(s.raw_offset)+delta).map_err(|_|Error::Overflow)?
        }else{s.raw_offset};
        let extent=u64::from(raw.max(virtual_size));
        if extent!=0{
            let begin=u64::from(s.rva);
            let end=align(begin.checked_add(extent).ok_or(Error::Overflow)?,sa)?;
            if begin<align(u64::from(image.header_size),sa)?||virtual_ranges.iter().any(|&(a,b)|begin<b&&a<end){return Err(Error::VirtualOverlap)}
            virtual_ranges.push((begin,end));image_end=image_end.max(end);
        }
        sections.push(SectionPlan{index:i,name:s.name,rva:s.rva,old_raw_offset:s.raw_offset,new_raw_offset:offset,
            old_raw_size:s.raw_size,new_raw_size:raw,old_virtual_size:s.virtual_size,new_virtual_size:virtual_size});
    }
    let new_image_size=u32_checked(image_end)?;
    let start=usize::try_from(old_start).map_err(|_|Error::Overflow)?;
    let end=usize::try_from(old_end).map_err(|_|Error::Overflow)?;
    let original=source.get(start..end).ok_or(Error::Structure)?;
    let mut padded=payload.to_vec();padded.resize(new_size as usize,0);
    let candidate=binary::rebuild(source,&[binary::Edit{offset:start,expected:original.to_vec(),replacement:padded}],output_limit).map_err(Error::Rebuild)?;
    // Independently verify every untouched file-backed section and the headers.
    if candidate.bytes().get(..image.header_size as usize)!=source.get(..image.header_size as usize){return Err(Error::Invariant)}
    for s in &sections{
        if s.index==index||s.old_raw_size==0{continue}
        let a=s.old_raw_offset as usize;let b=s.new_raw_offset as usize;let n=s.old_raw_size as usize;
        if candidate.bytes().get(b..b+n)!=source.get(a..a+n)||candidate.source_to_output(a)!=Some(b){return Err(Error::Invariant)}
    }
    Ok(Plan{candidate,selected:index,sections,new_image_size,file_alignment:fa,section_alignment:sa})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut[u8],i:usize,v:u16){b[i..i+2].copy_from_slice(&v.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,v:u32){b[i..i+4].copy_from_slice(&v.to_le_bytes())}
    fn fixture(raw:u32)->Vec<u8>{
        let mut b=vec![0;(0x400+raw) as usize];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,0x14c);w(&mut b,0x86,2);w(&mut b,0x94,224);
        let o=0x98;w(&mut b,o,0x10b);d(&mut b,o+28,0x400000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x4000);d(&mut b,o+60,0x200);d(&mut b,o+92,16);
        let s=o+224;b[s..s+5].copy_from_slice(b".rsrc");d(&mut b,s+8,raw);d(&mut b,s+12,0x1000);
        d(&mut b,s+16,raw);d(&mut b,s+20,0x200);d(&mut b,s+36,0x40000040);
        let s=s+40;b[s..s+5].copy_from_slice(b".data");d(&mut b,s+8,0x200);d(&mut b,s+12,0x3000);
        d(&mut b,s+16,0x200);d(&mut b,s+20,0x200+raw);d(&mut b,s+36,0xc0000040);
        b[0x200..(0x200+raw) as usize].fill(0x11);b[(0x200+raw) as usize..].fill(0x22);b
    }
    #[test]fn expansion_aligns_and_moves_later_raw_section(){
        let b=fixture(0x200);let p=plan(&b,0,&vec![0xab;513],8192).unwrap();
        assert_eq!(p.sections[0].new_raw_size,1024);assert_eq!(p.sections[0].new_virtual_size,513);
        assert_eq!(p.sections[1].new_raw_offset,0x600);assert_eq!(p.sections[1].rva,0x3000);
        assert_eq!(p.raw_candidate().bytes().len(),0x800);assert_eq!(&p.raw_candidate().bytes()[0x600..],&b[0x400..]);
        assert!(p.raw_candidate().bytes()[0x401..0x600].iter().all(|&v|v==0));
        assert_eq!(&p.raw_candidate().bytes()[..0x200],&b[..0x200]);
    }
    #[test]fn shrink_moves_later_section_back(){
        let b=fixture(0x400);let p=plan(&b,0,&[9;10],8192).unwrap();
        assert_eq!(p.sections[0].new_raw_size,0x200);assert_eq!(p.sections[1].new_raw_offset,0x400);
        assert_eq!(p.raw_candidate().bytes().len(),0x600);assert_eq!(&p.raw_candidate().bytes()[0x400..],&b[0x600..]);
    }
    #[test]fn no_raw_shift_for_equal_aligned_size(){
        let b=fixture(0x200);let p=plan(&b,0,&[7;100],8192).unwrap();
        assert_eq!(p.sections[1].new_raw_offset,0x400);assert_eq!(p.new_image_size,0x4000);
    }
    #[test]fn refuses_virtual_collision(){
        let b=fixture(0x200);
        assert_eq!(plan(&b,0,&vec![1;0x2001],32768),Err(Error::VirtualOverlap));
    }
    #[test]fn refuses_bad_alignment_and_code_section(){
        let mut b=fixture(0x200);d(&mut b,0x98+36,3);
        assert_eq!(plan(&b,0,&[1],8192),Err(Error::Alignment));
        let mut b=fixture(0x200);d(&mut b,0x98+224+36,0x60000020);
        assert_eq!(plan(&b,0,&[1],8192),Err(Error::Unsupported));
    }
    #[test]fn refuses_overlay_and_certificate(){
        let mut b=fixture(0x200);b.push(0);
        assert_eq!(plan(&b,0,&[1],8192),Err(Error::Unsupported));
        let mut b=fixture(0x200);d(&mut b,0x98+128,0x500);d(&mut b,0x98+132,8);
        assert_eq!(plan(&b,0,&[1],8192),Err(Error::Unsupported));
    }
    #[test]fn rejects_empty_unknown_and_output_budget(){
        let b=fixture(0x200);assert_eq!(plan(&b,0,&[],8192),Err(Error::Empty));
        assert_eq!(plan(&b,2,&[1],8192),Err(Error::Section));
        assert_eq!(plan(&b,0,&[1;513],0x600),Err(Error::Rebuild(binary::Error::Budget)));
    }
}
