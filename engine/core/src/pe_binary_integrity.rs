//! Independent byte-envelope verification for the restricted RT_STRING rebuild.
//! A verified candidate is not a proof of runtime equivalence or signature validity.
use crate::{Cancellation,ReadSession,binary_reconstruction as binary,pe_structure as pe,
    pe_resources as res,pe_resource_strings as strings,pe_resource_rebuilding as rebuild,
    pe_dependency_preservation as dependencies};
use std::io::{self,Cursor};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Dependency(dependencies::Error),Read(io::ErrorKind),Structure,Inventory,Target,Text,Header,Envelope,Padding,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Evidence{pub source_bytes:usize,pub output_bytes:usize,pub retained_bytes:usize,pub changed_header_bytes:usize,pub changed_record_bytes:usize,pub appended_block_bytes:usize,pub padding_bytes:usize}
#[derive(Debug,PartialEq,Eq)]
pub struct Verified{checked:dependencies::Checked,pub integrity:Evidence}
impl Verified{
    pub fn checked(&self)->&dependencies::Checked{&self.checked}
    pub fn bytes(&self)->&[u8]{self.checked.candidate().bytes()}
    pub fn into_checked(self)->dependencies::Checked{self.checked}
}
fn session(b:&[u8])->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,4*binary::MAX_OUTPUT as u64,Cancellation::default())}
fn image(b:&[u8])->Result<pe::Image,Error>{match pe::inspect(&mut session(b)).map_err(|e|Error::Read(e.kind()))?{pe::Verdict::Checked(i)=>Ok(i),_=>Err(Error::Structure)}}
fn inventory(b:&[u8])->Result<(Vec<res::Resource>,Vec<u64>),Error>{
    let mut spans=Vec::new();let mut records=Vec::new();
    match res::inspect_with_records(&mut session(b),&mut spans,&mut records).map_err(|e|Error::Read(e.kind()))?{
        res::Report::Checked(r) if r.len()==records.len()=>Ok((r,records)),_=>Err(Error::Inventory)}
}
fn get(b:&[u8],a:usize,n:usize)->Result<&[u8],Error>{b.get(a..a.checked_add(n).ok_or(Error::Overflow)?).ok_or(Error::Envelope)}
fn u32_at(b:&[u8],a:usize)->Result<u32,Error>{Ok(u32::from_le_bytes(get(b,a,4)?.try_into().unwrap()))}
fn u16_at(b:&[u8],a:usize)->Result<u16,Error>{Ok(u16::from_le_bytes(get(b,a,2)?.try_into().unwrap()))}
fn set(b:&mut[u8],a:usize,v:u32)->Result<(),Error>{b.get_mut(a..a.checked_add(4).ok_or(Error::Overflow)?).ok_or(Error::Header)?.copy_from_slice(&v.to_le_bytes());Ok(())}
fn align(n:usize,a:usize)->Result<usize,Error>{if !a.is_power_of_two(){return Err(Error::Structure)}Ok(n.checked_add(a-1).ok_or(Error::Overflow)?&!(a-1))}
fn target(r:&res::Resource,q:&rebuild::Request)->bool{r.resource_type==res::Identifier::Id(6)&&r.name==res::Identifier::Id(q.block)&&r.language==q.language}
fn units(b:&[u8],r:&res::Resource)->Result<strings::Block,Error>{strings::decode(r,get(b,usize::try_from(r.file_offset).map_err(|_|Error::Overflow)?,r.size as usize)?).map_err(|_|Error::Text)}
fn differences(a:&[u8],b:&[u8])->usize{a.iter().zip(b).filter(|(x,y)|x!=y).count()}
/// Private verifier takes raw slices to test rejection of tampered candidates.
/// Public admission always invokes the dependency gate first.
fn verify(source:&[u8],after:&[u8],q:&rebuild::Request)->Result<Evidence,Error>{
    if source.len()>binary::MAX_SOURCE||after.len()>binary::MAX_OUTPUT{return Err(Error::Budget)}
    let old=image(source)?;let new=image(after)?;
    let (resources,records)=inventory(source)?;let (next,next_records)=inventory(after)?;
    let (idx,r)=resources.iter().enumerate().find(|(_,r)|target(r,q)).ok_or(Error::Target)?;
    let n=next.get(idx).filter(|r|target(r,q)).ok_or(Error::Target)?;
    if records!=next_records||resources.len()!=next.len(){return Err(Error::Inventory)}
    let before=units(source,r)?;let rebuilt=units(after,n)?;
    let slot=usize::from(q.slot);
    if before.strings.get(slot).ok_or(Error::Text)?.units!=q.expected{return Err(Error::Text)}
    for (i,(a,b)) in before.strings.iter().zip(&rebuilt.strings).enumerate(){
        let wanted=if i==slot{&q.replacement}else{&a.units};
        if a.id!=b.id||a.slot!=b.slot||&b.units!=wanted{return Err(Error::Text)}
    }
    if q.expected==q.replacement{
        if after!=source{return Err(Error::Envelope)}
        return Ok(Evidence{source_bytes:source.len(),output_bytes:after.len(),retained_bytes:source.len(),changed_header_bytes:0,changed_record_bytes:0,appended_block_bytes:0,padding_bytes:0})
    }
    let root=old.directories.get(2).ok_or(Error::Structure)?.address;
    let (i,s)=old.sections.iter().enumerate().find(|(_,s)|s.rva==root&&s.name==*b".rsrc\0\0\0").ok_or(Error::Structure)?;
    let t=new.sections.get(i).ok_or(Error::Structure)?;
    let start=s.raw_offset as usize;let stop=start.checked_add(s.raw_size as usize).ok_or(Error::Overflow)?;
    let block_start=align(s.raw_size as usize,4)?;
    let block_end=block_start.checked_add(n.size as usize).ok_or(Error::Overflow)?;
    let new_raw=align(block_end,old.file_alignment as usize)?;
    let growth=new_raw.checked_sub(s.raw_size as usize).ok_or(Error::Envelope)?;
    let new_stop=start.checked_add(new_raw).ok_or(Error::Overflow)?;
    if new.sections.len()!=old.sections.len()||old.directories!=new.directories||
        t.raw_offset!=s.raw_offset||t.raw_size as usize!=new_raw||t.virtual_size as usize!=block_end||
        n.file_offset!= (start+block_start) as u64||n.data_rva!=root.checked_add(block_start as u32).ok_or(Error::Overflow)?||
        after.len()!=source.len().checked_add(growth).ok_or(Error::Overflow)?{return Err(Error::Envelope)}
    let hs=old.header_size as usize;
    let mut expected_header=get(source,0,hs)?.to_vec();
    let coff=u32_at(source,60)? as usize;let opt=coff+24;let table=opt+usize::from(u16_at(source,coff+20)?);
    let mut image_end=align(hs,old.section_alignment as usize)?;
    for (j,a) in old.sections.iter().enumerate(){
        let (raw,virt,offset)=if j==i{(new_raw,block_end,start)}else{
            let offset=if a.raw_size!=0&&a.raw_offset as usize>=stop{(a.raw_offset as usize).checked_add(growth).ok_or(Error::Overflow)?}else{a.raw_offset as usize};
            (a.raw_size as usize,a.virtual_size as usize,offset)
        };
        let row=table+j*40;
        set(&mut expected_header,row+8,u32::try_from(virt).map_err(|_|Error::Overflow)?)?;
        set(&mut expected_header,row+16,u32::try_from(raw).map_err(|_|Error::Overflow)?)?;
        set(&mut expected_header,row+20,u32::try_from(offset).map_err(|_|Error::Overflow)?)?;
        if raw.max(virt)!=0{image_end=image_end.max(align((a.rva as usize).checked_add(raw.max(virt)).ok_or(Error::Overflow)?,old.section_alignment as usize)?);}
    }
    set(&mut expected_header,opt+56,u32::try_from(image_end).map_err(|_|Error::Overflow)?)?;
    let init=u32_at(source,opt+8)?.checked_add(u32::try_from(growth).map_err(|_|Error::Overflow)?).ok_or(Error::Overflow)?;
    set(&mut expected_header,opt+8,init)?;
    if get(after,0,hs)?!=expected_header.as_slice(){return Err(Error::Header)}
    let record=usize::try_from(records[idx]).map_err(|_|Error::Overflow)?;
    if record<start||record.checked_add(8).ok_or(Error::Overflow)?>stop{return Err(Error::Envelope)}
    if u32_at(after,record)?!=n.data_rva||u32_at(after,record+4)?!=n.size{return Err(Error::Envelope)}
    if source[hs..record]!=after[hs..record]||source[record+8..stop]!=after[record+8..stop]||
       source[stop..]!=after[new_stop..]{return Err(Error::Envelope)}
    let pad_before=get(after,stop,block_start-s.raw_size as usize)?;
    let pad_after=get(after,start+block_end,new_raw-block_end)?;
    if pad_before.iter().chain(pad_after).any(|&v|v!=0){return Err(Error::Padding)}
    let changed_header_bytes=differences(&source[..hs],&after[..hs]);
    let changed_record_bytes=differences(&source[record..record+8],&after[record..record+8]);
    Ok(Evidence{source_bytes:source.len(),output_bytes:after.len(),retained_bytes:source.len()-changed_header_bytes-changed_record_bytes,
        changed_header_bytes,changed_record_bytes,appended_block_bytes:n.size as usize,padding_bytes:pad_before.len()+pad_after.len()})
}
pub fn rebuild_verified(source:&[u8],q:&rebuild::Request,output_limit:usize)->Result<Verified,Error>{
    let checked=dependencies::rebuild_checked(source,q,output_limit).map_err(Error::Dependency)?;
    let integrity=verify(source,checked.candidate().bytes(),q)?;
    Ok(Verified{checked,integrity})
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
        w(&mut b,0x20e,3);
        for (i,(ty,id,rva,size)) in [(3u32,7u32,0x1200u32,33u32),(6,2,0x1250,40),(14,1,0x1300,20)].into_iter().enumerate(){
            let node=40+i*48;let lang=node+24;let record=184+i*16;
            d(&mut b,0x210+i*8,ty);d(&mut b,0x214+i*8,0x80000000|node as u32);
            w(&mut b,0x200+node+14,1);d(&mut b,0x200+node+16,id);d(&mut b,0x200+node+20,0x80000000|lang as u32);
            w(&mut b,0x200+lang+14,1);d(&mut b,0x200+lang+16,1046);d(&mut b,0x200+lang+20,record as u32);
            d(&mut b,0x200+record,rva);d(&mut b,0x200+record+4,size);
        }
        // Header-only PNG; graph resolution proves identity, not pixels.
        b[0x400..0x408].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        b[0x408..0x40c].copy_from_slice(&13u32.to_be_bytes());b[0x40c..0x410].copy_from_slice(b"IHDR");
        b[0x410..0x414].copy_from_slice(&32u32.to_be_bytes());b[0x414..0x418].copy_from_slice(&32u32.to_be_bytes());b[0x418]=8;b[0x419]=6;
        w(&mut b,0x450,4);for (i,n) in "Sair".encode_utf16().enumerate(){w(&mut b,0x452+2*i,n)}
        w(&mut b,0x502,1);w(&mut b,0x504,1);b[0x506]=32;b[0x507]=32;
        d(&mut b,0x50e,33);w(&mut b,0x512,7);b
    }
    fn request()->rebuild::Request{rebuild::Request{block:2,language:res::Identifier::Id(1046),slot:0,expected:"Sair".encode_utf16().collect(),replacement:"Encerrar programa".encode_utf16().collect()}}

    #[test]fn verified_accounting_covers_all_bytes(){
        let b=fixture();let c=rebuild_verified(&b,&request(),8192).unwrap();let e=c.integrity;
        assert_eq!(e.retained_bytes+e.changed_header_bytes+e.changed_record_bytes,e.source_bytes);
        assert_eq!(e.source_bytes+e.appended_block_bytes+e.padding_bytes,e.output_bytes);
        assert_eq!(c.checked().evidence.exact_edges,1);
    }
    #[test]fn rejects_unlisted_header_mutation(){
        let b=fixture();let q=request();let c=rebuild_verified(&b,&q,8192).unwrap();let mut a=c.bytes().to_vec();a[0x40]^=1;
        assert_eq!(verify(&b,&a,&q),Err(Error::Header));
    }
    #[test]fn rejects_retained_old_block_mutation(){
        let b=fixture();let q=request();let c=rebuild_verified(&b,&q,8192).unwrap();let mut a=c.bytes().to_vec();a[0x452]^=1;
        assert_eq!(verify(&b,&a,&q),Err(Error::Envelope));
    }
    #[test]fn rejects_new_text_mutation(){
        let b=fixture();let q=request();let c=rebuild_verified(&b,&q,8192).unwrap();let mut a=c.bytes().to_vec();a[0x602]^=1;
        assert_eq!(verify(&b,&a,&q),Err(Error::Text));
    }
    #[test]fn rejects_nonzero_padding(){
        let b=fixture();let q=request();let c=rebuild_verified(&b,&q,8192).unwrap();let mut a=c.bytes().to_vec();a[0x7ff]=1;
        assert_eq!(verify(&b,&a,&q),Err(Error::Padding));
    }
    #[test]fn rejects_shifted_section_tampering(){
        let b=fixture();let q=request();let c=rebuild_verified(&b,&q,8192).unwrap();let mut a=c.bytes().to_vec();a[0x800]^=1;
        assert_eq!(verify(&b,&a,&q),Err(Error::Envelope));
    }
    #[test]fn noop_preserves_every_byte(){
        let b=fixture();let mut q=request();q.replacement=q.expected.clone();let c=rebuild_verified(&b,&q,8192).unwrap();
        assert_eq!(c.bytes(),b.as_slice());assert_eq!(c.integrity.retained_bytes,b.len());assert_eq!(c.integrity.appended_block_bytes,0);
    }
    #[test]fn dependency_failure_never_returns_verified_candidate(){
        let mut b=fixture();w(&mut b,0x512,8);
        assert_eq!(rebuild_verified(&b,&request(),8192),Err(Error::Dependency(dependencies::Error::Unresolved)));
    }
}
