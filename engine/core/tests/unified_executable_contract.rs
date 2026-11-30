use negrodroid_core::{Cancellation,ReadSession,unified_executable as u,instruction_route as r,elf_executable as elf,pe_executable as pe};
use std::io::{self,Cursor};
fn put(b:&mut[u8],at:usize,n:usize,v:u64){b[at..at+n].copy_from_slice(&v.to_le_bytes()[..n]);}
fn elf_image()->Vec<u8>{
    let mut b=vec![0;1024];b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at,n,v) in [(16,2,3),(18,2,62),(20,4,1),(24,8,0x1000),(32,8,64),(40,8,176),(52,2,64),(54,2,56),(56,2,2),(58,2,64),(60,2,3)]{put(&mut b,at,n,v);}
    for (at,n,v) in [(64,4,1),(68,4,5),(72,8,512),(80,8,0x1000),(96,8,128),(104,8,192),(112,8,512),
        (244,4,1),(248,8,6),(256,8,0x1000),(264,8,512),(272,8,32),(288,8,4),
        (308,4,8),(312,8,6),(320,8,0x1080),(328,8,640),(336,8,32),(352,8,4)]{put(&mut b,at,n,v);}
    b[512..544].fill(0x90);b
}
fn pe_image()->Vec<u8>{
    let mut b=vec![0;1024];b[..2].copy_from_slice(b"MZ");b[128..132].copy_from_slice(b"PE\0\0");
    for (at,n,v) in [(60,4,128),(132,2,0x8664),(134,2,2),(148,2,128),(150,2,2),
        (152,2,0x20b),(168,4,0x1000),(176,8,0x140000000),(184,4,4096),(188,4,512),(208,4,0x3000),(212,4,512),
        (288,4,600),(292,4,0x1000),(296,4,512),(300,4,512),(316,4,0x60000020),
        (328,4,100),(332,4,0x2000),(356,4,0x60000020)]{put(&mut b,at,n,v);}
    b[280..285].copy_from_slice(b".text");b[512..].fill(0x90);b
}
fn session(b:&[u8],budget:u64,c:Cancellation)->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,budget,c)}
fn open(b:&[u8])->u::Inspector<Cursor<&[u8]>>{u::Inspector::open(session(b,8192,Cancellation::default())).unwrap()}
#[test]fn typed_catalogs_preserve_format_specific_evidence(){
    let b=elf_image();let x=open(&b);let c=x.catalog();
    assert_eq!(c.format,u::Format::Elf);assert_eq!(c.selection,r::Selection::Exact(r::Architecture::X64));
    assert_eq!(c.regions,&[u::Region{id:u::SectionId::Elf(1),name:None,coordinates:u::Coordinates::Elf{virtual_address:0x1000},file_offset:512,size:32}]);
    assert_eq!(c.rejected,&[u::Rejected{id:u::SectionId::Elf(2),reason:u::Exclusion::Elf(elf::Exclusion::NotCodeSection)}]);
    let b=pe_image();let x=open(&b);let c=x.catalog();
    assert_eq!(c.format,u::Format::Pe);assert_eq!(c.regions,&[u::Region{id:u::SectionId::Pe(0),name:Some(*b".text\0\0\0"),coordinates:u::Coordinates::Pe{rva:0x1000,preferred_va:0x140001000},file_offset:512,size:512}]);
    assert_eq!(c.rejected,&[u::Rejected{id:u::SectionId::Pe(1),reason:u::Exclusion::Pe(pe::Exclusion::NoFileBackedVirtualBytes)}]);
}
#[test]fn facade_matches_both_native_engines(){
    let b=elf_image();let mut x=open(&b);let mut direct=elf::Inspector::open(session(&b,8192,Cancellation::default())).unwrap();
    let w=x.decode_window(u::SectionId::Elf(1),4,8,None).unwrap();
    assert_eq!(w,u::DecodedWindow::Elf(direct.decode_window(1,4,8,None).unwrap()));
    assert_eq!(w.summary().coordinates.address(),0x1004);
    let b=pe_image();let mut x=open(&b);let mut direct=pe::Inspector::open(session(&b,8192,Cancellation::default())).unwrap();
    let w=x.decode_window(u::SectionId::Pe(0),4,8,None).unwrap();
    assert_eq!(w,u::DecodedWindow::Pe(direct.decode_window(0,4,8,None).unwrap()));
    assert_eq!(w.summary().coordinates,u::Coordinates::Pe{rva:0x1004,preferred_va:0x140001004});
    assert_eq!(w.summary().file_offset,516);assert_eq!(w.raw(),&b[516..524]);
    assert_eq!(&w.metadata()[..4],b"NDIM");assert_eq!(&w.operands()[..4],b"NDOP");
}
#[test]fn format_mismatch_and_rejected_sections_do_not_read(){
    let b=elf_image();let mut x=open(&b);let before=x.remaining_budget();
    assert!(x.decode_window(u::SectionId::Pe(1),0,1,None).is_err());
    assert!(x.decode_window(u::SectionId::Elf(2),0,1,None).is_err());
    assert_eq!(x.remaining_budget(),before);
    let b=pe_image();let mut x=open(&b);let before=x.remaining_budget();
    assert!(x.decode_window(u::SectionId::Elf(0),0,1,None).is_err());
    assert_eq!(x.remaining_budget(),before);
}
#[test]fn partial_stops_do_not_advance_in_either_format(){
    for (mut b,id) in [(elf_image(),u::SectionId::Elf(1)),(pe_image(),u::SectionId::Pe(0))]{
        b[513]=0x0f;let mut x=open(&b);let w=x.decode_window(id,0,2,None).unwrap();let s=w.summary();
        assert_eq!((s.stop,s.consumed,s.rows,s.next_relative),(u::WindowStop::Truncated,1,1,None));
    }
}
#[test]fn budget_includes_probe_and_only_one_window_read(){
    let b=pe_image();let c=Cancellation::default();
    let mut x=u::Inspector::open(session(&b,4+64+24+128+80+4,c.clone())).unwrap();
    assert_eq!(x.remaining_budget(),4);x.decode_window(u::SectionId::Pe(0),0,4,None).unwrap();
    assert_eq!(x.remaining_budget(),0);c.cancel();
    assert_eq!(x.decode_window(u::SectionId::Pe(0),4,1,None).unwrap_err().kind(),io::ErrorKind::Interrupted);
}
#[test]fn malformed_magic_is_not_a_raw_fallback(){
    for b in [&b"MZ\0\0"[..],&b"\x7fELF"[..],&b"dex\n035\0"[..],&b"ABCD"[..],&b""[..]]{
        assert!(u::Inspector::open(session(b,8192,Cancellation::default())).is_err());
    }
}
#[test]fn empty_catalog_is_distinct_from_unknown_format(){
    let mut b=pe_image();put(&mut b,316,4,0x40000020);let x=open(&b);
    assert_eq!(x.catalog().format,u::Format::Pe);assert!(x.catalog().regions.is_empty());
}
#[test]fn cancellation_before_probe_fails_closed(){
    let b=elf_image();let c=Cancellation::default();c.cancel();
    match u::Inspector::open(session(&b,8192,c)){Err(e)=>assert_eq!(e.kind(),io::ErrorKind::Interrupted),Ok(_)=>panic!("cancelled open succeeded")}
}
