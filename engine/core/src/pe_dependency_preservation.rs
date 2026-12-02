//! Independent preservation gate for supported declared PE resource links.
//! Rejects unresolved links and parser problems, rather than claiming that
//! an unchanged broken graph is safe. Does not prove executable semantics,
//! nested import/relocation dependencies, or runtime references.
use crate::{Cancellation,ReadSession,binary_reconstruction as binary,pe_structure as pe,
    pe_resources as res,pe_resource_references as refs,pe_resource_rebuilding as rebuild};
use std::io::{self,Cursor};
pub const MAX_COMPARED_BYTES:usize=8*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Read(io::ErrorKind),Structure,UnsupportedDirectory,Graph,Unresolved,MalformedSource,Identity,Dependency,Payload,Section,Rebuild(rebuild::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Evidence{pub resources:usize,pub exact_edges:usize,pub unchanged_resources:usize,pub unchanged_sections:usize,pub compared_bytes:usize}
#[derive(Debug,PartialEq,Eq)]
pub struct Checked{candidate:rebuild::Candidate,pub evidence:Evidence}
impl Checked{
    pub fn candidate(&self)->&rebuild::Candidate{&self.candidate}
    pub fn into_candidate(self)->rebuild::Candidate{self.candidate}
}
fn session(b:&[u8])->ReadSession<Cursor<&[u8]>>{
    ReadSession::new(Cursor::new(b),b.len() as u64,4*binary::MAX_OUTPUT as u64,Cancellation::default())
}
fn image(b:&[u8])->Result<pe::Image,Error>{
    match pe::inspect(&mut session(b)).map_err(|e|Error::Read(e.kind()))?{
        pe::Verdict::Checked(i)=>Ok(i),_=>Err(Error::Structure)
    }
}
fn graph(b:&[u8])->Result<refs::Graph,Error>{
    match refs::inspect(&mut session(b)).map_err(|e|Error::Read(e.kind()))?{
        refs::Report::Checked(g)=>Ok(g),_=>Err(Error::Graph)
    }
}
fn complete(g:&refs::Graph)->Result<(),Error>{
    if !g.problems.is_empty(){return Err(Error::MalformedSource)}
    if g.edges.iter().any(|e|!matches!(e.resolution,refs::Resolution::Exact{..})){return Err(Error::Unresolved)}
    Ok(())
}
fn scope(i:&pe::Image)->Result<(),Error>{
    // Strict gate: nested structures of non-resource directories are not
    // yet independently audited. An ordinary PE may therefore be rejected.
    if i.directories.iter().enumerate().any(|(n,d)|n!=2&&(d.address!=0||d.size!=0)){return Err(Error::UnsupportedDirectory)}
    Ok(())
}
fn bytes_at(b:&[u8],offset:u64,size:u32)->Result<&[u8],Error>{
    let a=usize::try_from(offset).map_err(|_|Error::Payload)?;
    b.get(a..a.checked_add(size as usize).ok_or(Error::Payload)?).ok_or(Error::Payload)
}
fn is_target(r:&res::Resource,q:&rebuild::Request)->bool{
    r.resource_type==res::Identifier::Id(6)&&r.name==res::Identifier::Id(q.block)&&r.language==q.language
}
fn audit(source:&[u8],after:&[u8],q:&rebuild::Request,old:&pe::Image,before:&refs::Graph)->Result<Evidence,Error>{
    let new=image(after)?;scope(&new)?;
    let next=graph(after)?;complete(&next)?;
    if before.edges!=next.edges{return Err(Error::Dependency)}
    if before.resources.len()!=next.resources.len(){return Err(Error::Identity)}
    let mut evidence=Evidence{resources:before.resources.len(),exact_edges:before.edges.len(),unchanged_resources:0,unchanged_sections:0,compared_bytes:0};
    let mut targets=0;
    for (a,b) in before.resources.iter().zip(&next.resources){
        if a.resource_type!=b.resource_type||a.name!=b.name||a.language!=b.language||a.kind!=b.kind||a.code_page!=b.code_page{return Err(Error::Identity)}
        if is_target(a,q){targets+=1;continue}
        if a.data_rva!=b.data_rva||a.size!=b.size{return Err(Error::Dependency)}
        evidence.compared_bytes=evidence.compared_bytes.checked_add(a.size as usize).ok_or(Error::Budget)?;
        if evidence.compared_bytes>MAX_COMPARED_BYTES{return Err(Error::Budget)}
        if bytes_at(source,a.file_offset,a.size)?!=bytes_at(after,b.file_offset,b.size)?{return Err(Error::Payload)}
        evidence.unchanged_resources+=1;
    }
    if targets!=1{return Err(Error::Identity)}
    if old.kind!=new.kind||old.machine!=new.machine||old.characteristics!=new.characteristics||
       old.entry_rva!=new.entry_rva||old.image_base!=new.image_base||old.header_size!=new.header_size||
       old.section_alignment!=new.section_alignment||old.file_alignment!=new.file_alignment||
       old.directories!=new.directories||old.sections.len()!=new.sections.len(){return Err(Error::Section)}
    let root=old.directories.get(2).ok_or(Error::Section)?.address;
    let mut selected=0;
    for (a,b) in old.sections.iter().zip(&new.sections){
        if a.name!=b.name||a.rva!=b.rva||a.characteristics!=b.characteristics{return Err(Error::Section)}
        if a.rva==root&&a.name==*b".rsrc\0\0\0"{selected+=1;continue}
        if a.raw_size!=b.raw_size||a.virtual_size!=b.virtual_size{return Err(Error::Section)}
        if a.raw_size!=0&&bytes_at(source,u64::from(a.raw_offset),a.raw_size)?!=bytes_at(after,u64::from(b.raw_offset),b.raw_size)?{return Err(Error::Section)}
        evidence.unchanged_sections+=1;
    }
    if selected!=1{return Err(Error::Section)}
    Ok(evidence)
}
/// No candidate is returned unless all supported dependency gates succeed.
pub fn rebuild_checked(source:&[u8],q:&rebuild::Request,output_limit:usize)->Result<Checked,Error>{
    if source.len()>binary::MAX_SOURCE||output_limit>binary::MAX_OUTPUT{return Err(Error::Budget)}
    let old=image(source)?;scope(&old)?;
    let before=graph(source)?;complete(&before)?;
    let candidate=rebuild::rebuild(source,q,output_limit).map_err(Error::Rebuild)?;
    let evidence=audit(source,candidate.bytes(),q,&old,&before)?;
    Ok(Checked{candidate,evidence})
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
    #[test]fn exact_icon_dependency_survives_string_rebuild(){
        let b=fixture();let c=rebuild_checked(&b,&request(),8192).unwrap();
        assert_eq!(c.evidence,Evidence{resources:3,exact_edges:1,unchanged_resources:2,unchanged_sections:1,compared_bytes:53});
        assert_eq!(&c.candidate().bytes()[0x800..],&b[0x600..]);
    }
    #[test]fn missing_or_size_mismatch_blocks_gate(){
        let mut b=fixture();w(&mut b,0x512,8);assert_eq!(rebuild_checked(&b,&request(),8192),Err(Error::Unresolved));
        let mut b=fixture();d(&mut b,0x50e,32);assert_eq!(rebuild_checked(&b,&request(),8192),Err(Error::Unresolved));
    }
    #[test]fn malformed_group_blocks_gate(){
        let mut b=fixture();w(&mut b,0x502,0);assert_eq!(rebuild_checked(&b,&request(),8192),Err(Error::MalformedSource));
    }
    #[test]fn unaudited_directory_blocks_gate(){
        let mut b=fixture();d(&mut b,0x98+104,0x3000);d(&mut b,0x98+108,16);
        assert_eq!(rebuild_checked(&b,&request(),8192),Err(Error::UnsupportedDirectory));
    }
    #[test]fn independent_audit_rejects_changed_unrelated_payload(){
        let b=fixture();let q=request();let c=rebuild_checked(&b,&q,8192).unwrap();
        let mut after=c.into_candidate().into_bytes();after[0x419]^=1;
        assert_eq!(audit(&b,&after,&q,&image(&b).unwrap(),&graph(&b).unwrap()),Err(Error::Payload));
    }
    #[test]fn independent_audit_rejects_changed_retained_section(){
        let b=fixture();let q=request();let c=rebuild_checked(&b,&q,8192).unwrap();
        let mut after=c.into_candidate().into_bytes();after[0x800]^=1;
        assert_eq!(audit(&b,&after,&q,&image(&b).unwrap(),&graph(&b).unwrap()),Err(Error::Section));
    }
    #[test]fn stale_text_is_not_certified(){
        let b=fixture();let mut q=request();q.expected[0]=65;
        assert_eq!(rebuild_checked(&b,&q,8192),Err(Error::Rebuild(rebuild::Error::Conflict)));
    }
}
