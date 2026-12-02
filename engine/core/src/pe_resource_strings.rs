//! Read-only RT_STRING extraction from validated PE resource extents.
//! A block contains sixteen length-prefixed UTF-16LE strings; no guessed
//! terminators, normalization, lossy replacement or locale selection.
use crate::{ReadSession,pe_resources as res};
use std::io::{self,Read,Seek};
pub const SLOTS:usize=16;
pub const MAX_BLOCK_BYTES:usize=1024*1024;
pub const MAX_TOTAL_BYTES:usize=8*1024*1024;
pub const MAX_BLOCKS:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Issue{Identifier,Length,Truncated,Trailing,OffsetOverflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Unsupported{BlockBudget,TotalBudget,BlockCount}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Text{
    pub id:u32,pub slot:u8,pub length_offset:u64,pub text_offset:u64,pub byte_length:u32,
    pub units:Vec<u16>,pub unicode:Option<String>,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Block{pub resource:res::Resource,pub strings:Vec<Text>}
#[derive(Debug,PartialEq,Eq)]
pub enum Report{
    Inventory(res::Report),Checked(Vec<Block>),
    Malformed{resource:res::Resource,issue:Issue},
    Unsupported(Unsupported),
}
/// Interpret only an exact declared resource payload. Invalid surrogate
/// sequences remain available as raw units with unicode=None.
pub fn decode(resource:&res::Resource,bytes:&[u8])->Result<Block,Issue>{
    let res::Identifier::Id(block_id)=&resource.name else{return Err(Issue::Identifier)};
    if resource.resource_type!=res::Identifier::Id(6)||resource.kind!=res::Kind::StringTable||*block_id==0{
        return Err(Issue::Identifier)
    }
    if bytes.len()>MAX_BLOCK_BYTES||bytes.len()!=resource.size as usize{return Err(Issue::Length)}
    resource.file_offset.checked_add(bytes.len() as u64).ok_or(Issue::OffsetOverflow)?;
    let mut cursor=0usize;
    let mut strings=Vec::with_capacity(SLOTS);
    let first=(u32::from(*block_id)-1)*SLOTS as u32;
    for slot in 0..SLOTS{
        let header=bytes.get(cursor..cursor+2).ok_or(Issue::Truncated)?;
        let n=usize::from(u16::from_le_bytes([header[0],header[1]]));
        let text_start=cursor+2;
        let end=text_start.checked_add(n*2).ok_or(Issue::Length)?;
        let data=bytes.get(text_start..end).ok_or(Issue::Truncated)?;
        let units:Vec<u16>=data.chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect();
        let unicode=String::from_utf16(&units).ok();
        strings.push(Text{id:first+slot as u32,slot:slot as u8,length_offset:resource.file_offset+cursor as u64,
            text_offset:resource.file_offset+text_start as u64,byte_length:(n*2) as u32,units,unicode});
        cursor=end;
    }
    if cursor!=bytes.len(){return Err(Issue::Trailing)}
    Ok(Block{resource:resource.clone(),strings})
}
/// The inventory is rebuilt on this same read session. All source reads
/// charge the shared I/O budget, including payload bytes read twice.
pub fn inspect<R:Read+Seek>(s:&mut ReadSession<R>)->io::Result<Report>{
    let resources=match res::inspect(s)?{
        res::Report::Checked(r)=>r,
        other=>return Ok(Report::Inventory(other)),
    };
    let tables:Vec<_>=resources.into_iter().filter(|r|r.kind==res::Kind::StringTable).collect();
    if tables.len()>MAX_BLOCKS{return Ok(Report::Unsupported(Unsupported::BlockCount))}
    let mut total=0usize;
    for r in &tables{
        let size=r.size as usize;
        if size>MAX_BLOCK_BYTES{return Ok(Report::Unsupported(Unsupported::BlockBudget))}
        match total.checked_add(size){Some(n) if n<=MAX_TOTAL_BYTES=>total=n,_=>return Ok(Report::Unsupported(Unsupported::TotalBudget))}
    }
    let mut out=Vec::with_capacity(tables.len());
    for r in tables{
        s.cancellation.check()?;
        let bytes=s.read_window(r.file_offset,r.size as usize)?.bytes;
        match decode(&r,&bytes){
            Ok(b)=>out.push(b),
            Err(issue)=>return Ok(Report::Malformed{resource:r,issue}),
        }
    }
    s.cancellation.check()?;
    Ok(Report::Checked(out))
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Cancellation;
    use std::io::Cursor;
    fn payload(entries:&[(usize,&[u16])])->Vec<u8>{
        let mut out=Vec::new();
        for slot in 0..SLOTS{
            let units=entries.iter().find(|(s,_)|*s==slot).map(|(_,u)|*u).unwrap_or(&[]);
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for n in units{out.extend_from_slice(&n.to_le_bytes());}
        }
        out
    }
    fn resource(bytes:&[u8])->res::Resource{
        res::Resource{resource_type:res::Identifier::Id(6),name:res::Identifier::Id(2),language:res::Identifier::Id(1046),
            kind:res::Kind::StringTable,data_rva:0x1200,file_offset:0x400,size:bytes.len() as u32,code_page:1200}
    }
    #[test]fn sixteen_slots_ids_offsets_and_portuguese(){
        let words:Vec<_>="Configuração".encode_utf16().collect();
        let bytes=payload(&[(0,&words),(15,&[0x41])]);
        let b=decode(&resource(&bytes),&bytes).unwrap();
        assert_eq!(b.strings.len(),16);assert_eq!(b.strings[0].id,16);assert_eq!(b.strings[15].id,31);
        assert_eq!(b.strings[0].unicode.as_deref(),Some("Configuração"));
        assert_eq!(b.strings[0].length_offset,0x400);assert_eq!(b.strings[0].text_offset,0x402);
        assert_eq!(b.strings[1].length_offset,0x402+2*words.len() as u64);
        assert_eq!(b.resource.language,res::Identifier::Id(1046));
    }
    #[test]fn preserves_surrogates_and_embedded_nul(){
        let bytes=payload(&[(1,&[0xd83d,0xde00,0,65]),(2,&[0xd800])]);
        let b=decode(&resource(&bytes),&bytes).unwrap();
        assert_eq!(b.strings[1].unicode.as_deref(),Some("😀\0A"));
        assert_eq!(b.strings[2].units,vec![0xd800]);assert_eq!(b.strings[2].unicode,None);
    }
    #[test]fn empty_slots_are_not_discarded(){
        let bytes=payload(&[]);let b=decode(&resource(&bytes),&bytes).unwrap();
        assert_eq!(bytes.len(),32);assert!(b.strings.iter().all(|t|t.units.is_empty()&&t.unicode.as_deref()==Some("")));
    }
    #[test]fn truncations_and_trailing_bytes_rejected(){
        let bytes=payload(&[(0,&[65,66,67])]);
        for n in 0..bytes.len(){let b=&bytes[..n];assert_eq!(decode(&resource(b),b),Err(Issue::Truncated));}
        let mut b=bytes;b.push(0);assert_eq!(decode(&resource(&b),&b),Err(Issue::Trailing));
    }
    #[test]fn identifier_and_extent_fail_closed(){
        let bytes=payload(&[]);let mut r=resource(&bytes);r.name=res::Identifier::Id(0);
        assert_eq!(decode(&r,&bytes),Err(Issue::Identifier));
        let mut r=resource(&bytes);r.name=res::Identifier::Name(vec![65]);
        assert_eq!(decode(&r,&bytes),Err(Issue::Identifier));
        let mut r=resource(&bytes);r.size+=1;assert_eq!(decode(&r,&bytes),Err(Issue::Length));
        let mut r=resource(&bytes);r.file_offset=u64::MAX;assert_eq!(decode(&r,&bytes),Err(Issue::OffsetOverflow));
    }
    fn pe_fixture(data:&[u8])->Vec<u8>{
        fn p16(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
        fn p32(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
        let mut b=vec![0;0x600];b[..2].copy_from_slice(b"MZ");p32(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");p16(&mut b,0x84,0x14c);p16(&mut b,0x86,1);p16(&mut b,0x94,224);
        let o=0x98;p16(&mut b,o,0x10b);p32(&mut b,o+28,0x400000);p32(&mut b,o+32,0x1000);p32(&mut b,o+36,0x200);
        p32(&mut b,o+56,0x2000);p32(&mut b,o+60,0x200);p32(&mut b,o+92,16);
        p32(&mut b,o+112,0x1000);p32(&mut b,o+116,0x100);
        let sec=o+224;b[sec..sec+5].copy_from_slice(b".rsrc");p32(&mut b,sec+8,0x400);p32(&mut b,sec+12,0x1000);
        p32(&mut b,sec+16,0x400);p32(&mut b,sec+20,0x200);
        for (at,id,target) in [(0,6,0x80000018),(24,2,0x80000030),(48,1046,72)]{
            p16(&mut b,0x200+at+14,1);p32(&mut b,0x200+at+16,id);p32(&mut b,0x200+at+20,target);
        }
        p32(&mut b,0x248,0x1200);p32(&mut b,0x24c,data.len() as u32);p32(&mut b,0x250,1200);
        b[0x400..0x400+data.len()].copy_from_slice(data);b
    }
    fn read(b:Vec<u8>,budget:u64)->io::Result<Report>{let n=b.len() as u64;inspect(&mut ReadSession::new(Cursor::new(b),n,budget,Cancellation::default()))}
    #[test]fn pe_end_to_end_uses_checked_inventory(){
        let b=pe_fixture(&payload(&[(0,&[65])]));
        let Report::Checked(blocks)=read(b,4096).unwrap()else{panic!("strings")};
        assert_eq!(blocks.len(),1);assert_eq!(blocks[0].strings[0].unicode.as_deref(),Some("A"));
        assert_eq!(blocks[0].strings[0].text_offset,0x402);
    }
    #[test]fn malformed_payload_is_not_partial_success(){
        let b=pe_fixture(&[1,0]);assert!(matches!(read(b,4096).unwrap(),Report::Malformed{issue:Issue::Truncated,..}));
    }
    #[test]fn payload_io_budget_is_charged(){
        let b=pe_fixture(&payload(&[]));let n=b.len() as u64;
        let mut s=ReadSession::new(Cursor::new(b.clone()),n,4096,Cancellation::default());
        res::inspect(&mut s).unwrap();let spent=4096-s.remaining_budget();
        assert!(read(b.clone(),spent+31).is_err());assert!(matches!(read(b,spent+32).unwrap(),Report::Checked(_)));
    }
}
