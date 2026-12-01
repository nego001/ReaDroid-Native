//! Controlled, fixed-size RT_STRING replacement in an owned in-memory copy.
//! No filesystem writes, signature repair, code editing, or executable loading.
//! Restricts edits to recognized string text in a non-executable .rsrc section.
use crate::{Cancellation,ReadSession,pe_structure as pe,pe_resources as res,pe_resource_strings as strings};
use std::io::{self,Cursor};
pub const MAX_SOURCE:usize=16*1024*1024;
pub const MAX_EDIT_BYTES:usize=4096;
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Request{pub block:u16,pub language:res::Identifier,pub slot:u8,pub expected:Vec<u16>,pub replacement:Vec<u16>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,InvalidRequest,Read(io::ErrorKind),Structure,Inventory,Missing,MalformedString,Conflict,Isolation,Validation}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Receipt{pub string_id:u32,pub file_offset:u64,pub byte_length:u32,pub changed_bytes:usize}
#[derive(Debug,PartialEq,Eq)]
pub struct Replacement{bytes:Vec<u8>,pub receipt:Receipt}
impl Replacement{
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn into_bytes(self)->Vec<u8>{self.bytes}
}
fn session(b:&[u8])->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,4*MAX_SOURCE as u64,Cancellation::default())}
fn structure(b:&[u8])->Result<pe::Image,Error>{
    match pe::inspect(&mut session(b)).map_err(|e|Error::Read(e.kind()))?{
        pe::Verdict::Checked(i)=>Ok(i),_=>Err(Error::Structure)
    }
}
fn inventory(b:&[u8])->Result<(Vec<res::Resource>,Vec<(u64,u64)>),Error>{
    let mut spans=Vec::new();
    match res::inspect_with_metadata(&mut session(b),&mut spans).map_err(|e|Error::Read(e.kind()))?{
        res::Report::Checked(r)=>Ok((r,spans)),_=>Err(Error::Inventory)
    }
}
fn intersects(a:(u64,u64),b:(u64,u64))->bool{a.0<b.1&&b.0<a.1}
fn payload<'a>(source:&'a[u8],r:&res::Resource)->Result<&'a[u8],Error>{
    let start=usize::try_from(r.file_offset).map_err(|_|Error::Isolation)?;
    let end=start.checked_add(r.size as usize).ok_or(Error::Isolation)?;
    source.get(start..end).ok_or(Error::Isolation)
}
pub fn replace(source:&[u8],request:&Request)->Result<Replacement,Error>{
    if source.len()>MAX_SOURCE{return Err(Error::Budget)}
    if request.block==0||usize::from(request.slot)>=strings::SLOTS||request.expected.is_empty()||
        request.expected.len()!=request.replacement.len()||String::from_utf16(&request.replacement).is_err(){
        return Err(Error::InvalidRequest)
    }
    if request.expected.len()>MAX_EDIT_BYTES/2{return Err(Error::Budget)}
    let image=structure(source)?;
    let (resources,metadata)=inventory(source)?;
    let (index,resource)=resources.iter().enumerate().find(|(_,r)|r.resource_type==res::Identifier::Id(6)&&
        r.name==res::Identifier::Id(request.block)&&r.language==request.language).ok_or(Error::Missing)?;
    let block=strings::decode(resource,payload(source,resource)?).map_err(|_|Error::MalformedString)?;
    let text=block.strings.get(usize::from(request.slot)).ok_or(Error::Validation)?;
    if text.units!=request.expected{return Err(Error::Conflict)}
    let start=text.text_offset;let end=start.checked_add(u64::from(text.byte_length)).ok_or(Error::Isolation)?;
    let patch=(start,end);
    let resource_end=resource.file_offset.checked_add(u64::from(resource.size)).ok_or(Error::Isolation)?;
    if start<resource.file_offset||end>resource_end{return Err(Error::Isolation)}
    // Reject code sections, aliases with other resources, and every visited
    // resource metadata extent. Never trust a resource label by itself.
    let section=image.sections.iter().find(|s|u64::from(s.raw_offset)<=resource.file_offset&&
        resource_end<=u64::from(s.raw_offset)+u64::from(s.raw_size)).ok_or(Error::Isolation)?;
    if &section.name!=b".rsrc\0\0\0"||section.characteristics&0x20000020!=0{return Err(Error::Isolation)}
    if metadata.iter().any(|&m|intersects(patch,m)){return Err(Error::Isolation)}
    for (i,r) in resources.iter().enumerate(){
        if i==index||r.size==0{continue}
        let stop=r.file_offset.checked_add(u64::from(r.size)).ok_or(Error::Isolation)?;
        if intersects(patch,(r.file_offset,stop)){return Err(Error::Isolation)}
    }
    // Conservative: reject other nonempty PE directories in this section.
    // Security directory #4 uses file offsets, not RVAs.
    for (i,d) in image.directories.iter().enumerate(){
        if i==2||d.size==0{continue}
        let extent=if i==4{(u64::from(section.raw_offset),u64::from(section.raw_offset)+u64::from(section.raw_size))}
        else{(u64::from(section.rva),u64::from(section.rva)+u64::from(section.raw_size.max(section.virtual_size)))};
        let dir=(u64::from(d.address),u64::from(d.address)+u64::from(d.size));
        if intersects(extent,dir){return Err(Error::Isolation)}
    }
    let mut bytes=source.to_vec();
    let a=usize::try_from(start).map_err(|_|Error::Isolation)?;
    let z=usize::try_from(end).map_err(|_|Error::Isolation)?;
    let target=bytes.get_mut(a..z).ok_or(Error::Isolation)?;
    for (pair,unit) in target.chunks_exact_mut(2).zip(&request.replacement){pair.copy_from_slice(&unit.to_le_bytes())}
    let changed_bytes=source[a..z].iter().zip(&bytes[a..z]).filter(|(x,y)|x!=y).count();
    // Reparse the candidate from scratch; reject any structural change.
    if structure(&bytes)?!=image||inventory(&bytes)?!=(resources.clone(),metadata){return Err(Error::Validation)}
    let after=strings::decode(resource,payload(&bytes,resource)?).map_err(|_|Error::Validation)?;
    if after.strings.len()!=block.strings.len(){return Err(Error::Validation)}
    for (i,(before,after)) in block.strings.iter().zip(&after.strings).enumerate(){
        if i==usize::from(request.slot){
            if after.units!=request.replacement||before.id!=after.id||before.text_offset!=after.text_offset||
                before.byte_length!=after.byte_length||before.length_offset!=after.length_offset{return Err(Error::Validation)}
        }else if before!=after{return Err(Error::Validation)}
    }
    if bytes[..a]!=source[..a]||bytes[z..]!=source[z..]{return Err(Error::Validation)}
    Ok(Replacement{bytes,receipt:Receipt{string_id:text.id,file_offset:start,byte_length:text.byte_length,changed_bytes}})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
    fn fixture()->Vec<u8>{
        let mut b=vec![0;0x600];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,0x14c);w(&mut b,0x86,1);w(&mut b,0x94,224);
        let o=0x98;w(&mut b,o,0x10b);d(&mut b,o+28,0x400000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x2000);d(&mut b,o+60,0x200);d(&mut b,o+92,16);
        d(&mut b,o+112,0x1000);d(&mut b,o+116,0x400);
        let sec=o+224;b[sec..sec+5].copy_from_slice(b".rsrc");d(&mut b,sec+8,0x400);d(&mut b,sec+12,0x1000);
        d(&mut b,sec+16,0x400);d(&mut b,sec+20,0x200);d(&mut b,sec+36,0x40000040);
        for (at,id,target) in [(0,6,0x80000018),(24,2,0x80000030),(48,1046,72)]{
            w(&mut b,0x200+at+14,1);d(&mut b,0x200+at+16,id);d(&mut b,0x200+at+20,target);
        }
        d(&mut b,0x248,0x1200);d(&mut b,0x24c,40);d(&mut b,0x250,1200);
        w(&mut b,0x400,4);for (i,n) in "Sair".encode_utf16().enumerate(){w(&mut b,0x402+i*2,n)}
        b
    }
    fn request()->Request{Request{block:2,language:res::Identifier::Id(1046),slot:0,expected:"Sair".encode_utf16().collect(),replacement:"Menu".encode_utf16().collect()}}
    #[test]fn exact_copy_only_and_reparse(){
        let b=fixture();let original=b.clone();let r=replace(&b,&request()).unwrap();
        assert_eq!(b,original);assert_eq!(r.receipt.string_id,16);assert_eq!(r.receipt.file_offset,0x402);assert_eq!(r.receipt.byte_length,8);
        assert_eq!(r.receipt.changed_bytes,4);assert_eq!(&r.bytes()[..0x402],&b[..0x402]);assert_eq!(&r.bytes()[0x40a..],&b[0x40a..]);
        let strings::Report::Checked(v)=strings::inspect(&mut session(r.bytes())).unwrap()else{panic!("strings")};
        assert_eq!(v[0].strings[0].unicode.as_deref(),Some("Menu"));
    }
    #[test]fn stale_expected_bytes_and_language_fail(){
        let b=fixture();let mut q=request();q.expected[0]=65;assert_eq!(replace(&b,&q),Err(Error::Conflict));
        q=request();q.language=res::Identifier::Id(1033);assert_eq!(replace(&b,&q),Err(Error::Missing));
    }
    #[test]fn length_and_invalid_unicode_fail(){
        let b=fixture();let mut q=request();q.replacement.push(65);assert_eq!(replace(&b,&q),Err(Error::InvalidRequest));
        q=request();q.replacement[0]=0xd800;assert_eq!(replace(&b,&q),Err(Error::InvalidRequest));
    }
    #[test]fn code_section_and_other_directory_are_rejected(){
        let mut b=fixture();d(&mut b,0x98+224+36,0x60000020);assert_eq!(replace(&b,&request()),Err(Error::Isolation));
        let mut b=fixture();d(&mut b,0x98+104,0x1200);d(&mut b,0x98+108,16);assert_eq!(replace(&b,&request()),Err(Error::Isolation));
    }
    #[test]fn overlapping_metadata_is_rejected_even_with_valid_strings(){
        let mut b=fixture();
        // Payload starts inside its own data record's code-page field.
        d(&mut b,0x248,0x1050);d(&mut b,0x24c,40);
        b[0x250..0x278].fill(0);w(&mut b,0x250,4);
        for (i,n) in "Sair".encode_utf16().enumerate(){w(&mut b,0x252+i*2,n)}
        let (resources,spans)=inventory(&b).unwrap();
        let parsed=strings::decode(&resources[0],payload(&b,&resources[0]).unwrap()).unwrap();
        assert_eq!(parsed.strings[0].unicode.as_deref(),Some("Sair"));
        assert!(spans.iter().any(|&m|intersects((0x252,0x25a),m)));
        assert_eq!(replace(&b,&request()),Err(Error::Isolation));
    }
    #[test]fn shared_payload_with_another_language_is_rejected(){
        let mut b=fixture();
        b.copy_within(0x248..0x258,0x280);b.copy_within(0x248..0x258,0x290);
        w(&mut b,0x23e,2);d(&mut b,0x244,128);
        d(&mut b,0x248,1033);d(&mut b,0x24c,144);
        let (resources,_)=inventory(&b).unwrap();
        assert_eq!(resources.len(),2);assert_eq!(resources[0].file_offset,resources[1].file_offset);
        assert_eq!(replace(&b,&request()),Err(Error::Isolation));
    }
    #[test]fn noop_is_exact(){
        let b=fixture();let mut q=request();q.replacement=q.expected.clone();
        let r=replace(&b,&q).unwrap();assert_eq!(r.bytes(),b.as_slice());assert_eq!(r.receipt.changed_bytes,0);
    }
    #[test]fn reverse_request_restores_original(){
        let b=fixture();let mut q=request();let r=replace(&b,&q).unwrap();
        std::mem::swap(&mut q.expected,&mut q.replacement);
        assert_eq!(replace(r.bytes(),&q).unwrap().bytes(),b.as_slice());
    }
}
