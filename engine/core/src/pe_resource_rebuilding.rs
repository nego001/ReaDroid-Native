//! Variable-length RT_STRING reconstruction by appending a replacement block
//! to a dedicated PE resource section. Retains old bytes except the selected
//! data record and audited header fixups. No loader or dependency guarantee.
use crate::{Cancellation,ReadSession,pe_structure as pe,pe_resources as res,pe_resource_strings as strings,
    pe_reconstruction_fixups as fix,binary_reconstruction as binary};
use std::io::{self,Cursor};
pub const MAX_TEXT_UNITS:usize=65535;
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Request{pub block:u16,pub language:res::Identifier,pub slot:u8,pub expected:Vec<u16>,pub replacement:Vec<u16>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Request,Read(io::ErrorKind),Structure,Inventory,Missing,Conflict,Isolation,Malformed,Overflow,Fixups(fix::Error),Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Receipt{pub string_id:u32,pub old_units:usize,pub new_units:usize,pub old_rva:u32,pub new_rva:u32,pub old_size:u32,pub new_size:u32,pub data_record:u64}
#[derive(Debug,PartialEq,Eq)]
pub struct Candidate{bytes:Vec<u8>,pub receipt:Receipt,pub fixups:Vec<fix::Fixup>}
impl Candidate{pub fn bytes(&self)->&[u8]{&self.bytes}pub fn into_bytes(self)->Vec<u8>{self.bytes}}
fn session(b:&[u8])->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,4*binary::MAX_OUTPUT as u64,Cancellation::default())}
fn image(b:&[u8])->Result<pe::Image,Error>{match pe::inspect(&mut session(b)).map_err(|e|Error::Read(e.kind()))?{pe::Verdict::Checked(i)=>Ok(i),_=>Err(Error::Structure)}}
type Inventory=(Vec<res::Resource>,Vec<(u64,u64)>,Vec<u64>);
fn inventory(b:&[u8])->Result<Inventory,Error>{
    let mut spans=Vec::new();let mut records=Vec::new();
    match res::inspect_with_records(&mut session(b),&mut spans,&mut records).map_err(|e|Error::Read(e.kind()))?{
        res::Report::Checked(r) if r.len()==records.len()=>Ok((r,spans,records)),_=>Err(Error::Inventory)}
}
fn payload<'a>(b:&'a[u8],r:&res::Resource)->Result<&'a[u8],Error>{
    let a=usize::try_from(r.file_offset).map_err(|_|Error::Overflow)?;
    b.get(a..a.checked_add(r.size as usize).ok_or(Error::Overflow)?).ok_or(Error::Isolation)
}
fn overlap(a:(u64,u64),b:(u64,u64))->bool{a.0<b.1&&b.0<a.1}
fn range(r:&res::Resource)->(u64,u64){(r.file_offset,r.file_offset+u64::from(r.size))}
fn identity(a:&res::Resource,b:&res::Resource)->bool{
    a.resource_type==b.resource_type&&a.name==b.name&&a.language==b.language&&a.kind==b.kind&&a.code_page==b.code_page
}
pub fn rebuild(source:&[u8],q:&Request,output_limit:usize)->Result<Candidate,Error>{
    if source.len()>binary::MAX_SOURCE||output_limit>binary::MAX_OUTPUT{return Err(Error::Budget)}
    if q.block==0||usize::from(q.slot)>=strings::SLOTS||q.expected.len()>MAX_TEXT_UNITS||q.replacement.len()>MAX_TEXT_UNITS||
       String::from_utf16(&q.replacement).is_err(){return Err(Error::Request)}
    let old=image(source)?;
    let dir=old.directories.get(2).filter(|d|d.size>=16).ok_or(Error::Inventory)?;
    let (section_index,section)=old.sections.iter().enumerate().find(|(_,s)|s.rva==dir.address&&s.name==*b".rsrc\0\0\0").ok_or(Error::Isolation)?;
    if section.virtual_size>section.raw_size||dir.size>section.raw_size{return Err(Error::Isolation)}
    let base=u64::from(section.raw_offset);let end=base+u64::from(section.raw_size);
    let (resources,spans,records)=inventory(source)?;
    let (idx,r)=resources.iter().enumerate().find(|(_,r)|r.resource_type==res::Identifier::Id(6)&&r.name==res::Identifier::Id(q.block)&&r.language==q.language).ok_or(Error::Missing)?;
    if range(r).0<base||range(r).1>end{return Err(Error::Isolation)}
    let record=records[idx];let record_range=(record,record+16);
    if record<base||record+16>base+u64::from(dir.size){return Err(Error::Isolation)}
    // No alias or overlapping metadata/data record, even when the parser
    // can read it. Do not alter any byte shared with another resource.
    if spans.iter().filter(|&&s|overlap(s,record_range)).count()!=1||
       resources.iter().any(|r|overlap(range(r),record_range))||
       spans.iter().any(|&s|overlap(s,range(r)))||
       resources.iter().enumerate().any(|(i,x)|i!=idx&&overlap(range(x),range(r))){return Err(Error::Isolation)}
    let before=strings::decode(r,payload(source,r)?).map_err(|_|Error::Malformed)?;
    let text=&before.strings[usize::from(q.slot)];
    if text.units!=q.expected{return Err(Error::Conflict)}
    let mut receipt=Receipt{string_id:text.id,old_units:q.expected.len(),new_units:q.replacement.len(),old_rva:r.data_rva,new_rva:r.data_rva,old_size:r.size,new_size:r.size,data_record:record};
    if q.expected==q.replacement{
        if source.len()>output_limit{return Err(Error::Budget)}
        return Ok(Candidate{bytes:source.to_vec(),receipt,fixups:Vec::new()})
    }
    let mut block=Vec::new();
    for (i,t) in before.strings.iter().enumerate(){
        let units=if i==usize::from(q.slot){&q.replacement}else{&t.units};
        block.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for &u in units{block.extend_from_slice(&u.to_le_bytes());}
    }
    if block.len()>strings::MAX_BLOCK_BYTES{return Err(Error::Budget)}
    // Append after the entire existing raw section, preserving old payloads
    // (including the superseded string block) rather than guessing free space.
    let start=section.raw_offset as usize;let stop=usize::try_from(end).map_err(|_|Error::Overflow)?;
    let mut section_bytes=source.get(start..stop).ok_or(Error::Isolation)?.to_vec();
    let appended=section_bytes.len().checked_add(3).ok_or(Error::Overflow)?&!3;
    if appended.checked_add(block.len()).ok_or(Error::Overflow)?>binary::MAX_EDIT_BYTES{return Err(Error::Budget)}
    section_bytes.resize(appended,0);
    section_bytes.extend_from_slice(&block);
    let new_rva=section.rva.checked_add(u32::try_from(appended).map_err(|_|Error::Overflow)?).ok_or(Error::Overflow)?;
    let new_size=u32::try_from(block.len()).map_err(|_|Error::Overflow)?;
    let at=usize::try_from(record-base).map_err(|_|Error::Overflow)?;
    section_bytes[at..at+4].copy_from_slice(&new_rva.to_le_bytes());
    section_bytes[at+4..at+8].copy_from_slice(&new_size.to_le_bytes());
    let candidate=fix::recalculate(source,section_index,&section_bytes,Some(dir.size),output_limit).map_err(Error::Fixups)?;
    let (after,after_spans,after_records)=inventory(candidate.bytes())?;
    if after.len()!=resources.len()||after_spans!=spans||after_records!=records{return Err(Error::Invariant)}
    for (i,(a,b)) in resources.iter().zip(&after).enumerate(){
        if !identity(a,b){return Err(Error::Invariant)}
        if i==idx{
            if b.data_rva!=new_rva||b.size!=new_size||payload(candidate.bytes(),b)?!=block.as_slice(){return Err(Error::Invariant)}
            let decoded=strings::decode(b,payload(candidate.bytes(),b)?).map_err(|_|Error::Invariant)?;
            for (j,(x,y)) in before.strings.iter().zip(&decoded.strings).enumerate(){
                let expected=if j==usize::from(q.slot){&q.replacement}else{&x.units};
                if x.id!=y.id||x.slot!=y.slot||&y.units!=expected{return Err(Error::Invariant)}
            }
        }else if a.data_rva!=b.data_rva||a.size!=b.size||payload(source,a)?!=payload(candidate.bytes(),b)?{return Err(Error::Invariant)}
    }
    // All old section bytes except the chosen record's RVA and size remain exact.
    let copied=candidate.bytes().get(start..stop).ok_or(Error::Invariant)?;
    let original=&source[start..stop];
    if copied[..at]!=original[..at]||copied[at+8..]!=original[at+8..]{return Err(Error::Invariant)}
    receipt.new_rva=new_rva;receipt.new_size=new_size;
    Ok(Candidate{bytes:candidate.bytes().to_vec(),receipt,fixups:candidate.fixups})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
    fn fixture()->Vec<u8>{
        let mut b=vec![0;0x800];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,0x14c);w(&mut b,0x86,2);w(&mut b,0x94,224);
        let o=0x98;w(&mut b,o,0x10b);d(&mut b,o+8,0x600);d(&mut b,o+28,0x400000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x4000);d(&mut b,o+60,0x200);d(&mut b,o+92,16);d(&mut b,o+112,0x1000);d(&mut b,o+116,0x100);
        let s=o+224;b[s..s+5].copy_from_slice(b".rsrc");d(&mut b,s+8,0x400);d(&mut b,s+12,0x1000);d(&mut b,s+16,0x400);d(&mut b,s+20,0x200);d(&mut b,s+36,0x40000040);
        let s=s+40;b[s..s+5].copy_from_slice(b".data");d(&mut b,s+8,0x200);d(&mut b,s+12,0x3000);d(&mut b,s+16,0x200);d(&mut b,s+20,0x600);d(&mut b,s+36,0xc0000040);b[0x600..].fill(0x5a);
        w(&mut b,0x20e,1);d(&mut b,0x210,6);d(&mut b,0x214,0x80000018);
        w(&mut b,0x226,1);d(&mut b,0x228,2);d(&mut b,0x22c,0x80000030);
        w(&mut b,0x23e,2);d(&mut b,0x240,1033);d(&mut b,0x244,0x60);d(&mut b,0x248,1046);d(&mut b,0x24c,0x70);
        for (at,rva) in [(0x260,0x1200),(0x270,0x1280)]{d(&mut b,at,rva);d(&mut b,at+4,42);d(&mut b,at+8,1200);}
        for (at,text) in [(0x400,"Exit"),(0x480,"Sair")]{w(&mut b,at,4);for (i,n) in text.encode_utf16().enumerate(){w(&mut b,at+2+i*2,n)}w(&mut b,at+10,1);w(&mut b,at+12,65);}
        b
    }
    fn q(s:&str)->Request{Request{block:2,language:res::Identifier::Id(1046),slot:0,expected:"Sair".encode_utf16().collect(),replacement:s.encode_utf16().collect()}}
    #[test]fn longer_text_moves_block_and_preserves_other_language_and_section(){
        let b=fixture();let c=rebuild(&b,&q("Encerrar programa"),8192).unwrap();
        assert_eq!(c.receipt.new_rva,0x1400);assert_eq!(c.receipt.data_record,0x270);assert_eq!(c.receipt.string_id,16);
        let strings::Report::Checked(v)=strings::inspect(&mut session(c.bytes())).unwrap()else{panic!("strings")};
        assert_eq!(v[0].strings[0].unicode.as_deref(),Some("Exit"));assert_eq!(v[1].strings[0].unicode.as_deref(),Some("Encerrar programa"));
        assert_eq!(v[1].strings[1].unicode.as_deref(),Some("A"));assert_eq!(&c.bytes()[0x800..],&b[0x600..]);assert_eq!(&c.bytes()[0x480..0x4aa],&b[0x480..0x4aa]);
    }
    #[test]fn shorter_and_empty_strings(){
        for s in ["X",""]{let b=fixture();let c=rebuild(&b,&q(s),8192).unwrap();assert!(c.receipt.new_size<c.receipt.old_size);assert_eq!(c.receipt.new_units,s.len());}
    }
    #[test]fn unicode_and_exact_expected_units(){
        let b=fixture();let c=rebuild(&b,&q("A😀"),8192).unwrap();assert_eq!(c.receipt.new_units,3);
        let mut request=q("X");request.expected[0]=0;assert_eq!(rebuild(&b,&request,8192),Err(Error::Conflict));
    }
    #[test]fn rejects_invalid_slot_and_unicode(){
        let b=fixture();let mut request=q("X");request.slot=16;assert_eq!(rebuild(&b,&request,8192),Err(Error::Request));
        request.slot=0;request.replacement=vec![0xd800];assert_eq!(rebuild(&b,&request,8192),Err(Error::Request));
    }
    #[test]fn rejects_shared_data_entry_and_payload(){
        let mut b=fixture();d(&mut b,0x24c,0x60);assert_eq!(rebuild(&b,&q("X"),8192),Err(Error::Isolation));
        let mut b=fixture();d(&mut b,0x270,0x1200);assert_eq!(rebuild(&b,&q("X"),8192),Err(Error::Isolation));
    }
    #[test]fn no_op_and_budget(){
        let b=fixture();let c=rebuild(&b,&q("Sair"),8192).unwrap();assert_eq!(c.bytes(),b.as_slice());assert!(c.fixups.is_empty());
        assert!(matches!(rebuild(&b,&q("Longer"),b.len()),Err(Error::Fixups(_))));
    }
    #[test]fn virtual_tail_and_collision_are_rejected(){
        let mut b=fixture();d(&mut b,0x98+224+8,0x500);assert_eq!(rebuild(&b,&q("X"),8192),Err(Error::Isolation));
        let b=fixture();assert!(matches!(rebuild(&b,&q(&"A".repeat(5000)),32768),Err(Error::Fixups(_))));
    }
}
