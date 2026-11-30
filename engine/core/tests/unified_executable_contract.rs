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

fn wire_u32(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn wire_u64(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
#[test]fn universal_catalog_retains_typed_coordinates(){
    use negrodroid_core::unified_executable_wire as w;
    for (b,format,section,rva,va,size,name,reason) in [
        (elf_image(),1,1,0,0x1000,32,[0;8],1),
        (pe_image(),2,0,0x1000,0x140001000,512,*b".text\0\0\0",2)
    ]{
        let c=w::catalog(&b).unwrap();
        assert_eq!(&c[..8],&[b'N',b'D',b'U',b'C',1,format,2,0]);
        assert_eq!([8,12,16].map(|p|wire_u32(&c,p)),[1024,1,1]);
        assert_eq!(wire_u32(&c,20),section);assert_eq!(&c[24..32],&name);
        assert_eq!(wire_u32(&c,32),rva);assert_eq!([36,44,52].map(|p|wire_u64(&c,p)),[512,va,size]);
        assert_eq!(wire_u32(&c,60),section+1);assert_eq!(&c[64..],&[reason,0,0,0]);assert_eq!(c.len(),68);
    }
}
#[test]fn universal_window_exact_payload_and_legacy_parity(){
    use negrodroid_core::{unified_executable_wire as w,elf_explorer_wire as ew,pe_explorer_wire as pw};
    for (b,format,section,rva,va,remaining) in [(elf_image(),1,1,0,0x1004,20),(pe_image(),2,0,0x1004,0x140001004,500)]{
        let c=w::window(&b,format,section,4,8,0).unwrap();
        assert_eq!(&c[..12],&[b'N',b'D',b'U',b'W',1,format,2,0,1,0,0,0]);
        assert_eq!([12,16].map(|p|wire_u32(&c,p)),[section,rva]);
        assert_eq!([20,28,36,44,52].map(|p|wire_u64(&c,p)),[4,516,va,remaining,12]);
        assert_eq!([60,64,68,72].map(|p|wire_u32(&c,p)),[8,8,8,8]);
        let m=wire_u32(&c,76) as usize;let o=wire_u32(&c,80) as usize;
        assert_eq!(c.len(),84+8+m+o);assert_eq!(&c[84..92],&b[516..524]);
        let legacy=if format==1{ew::window(&b,section,4,8,0).unwrap()}else{pw::window(&b,section,4,8,0).unwrap()};
        let header=if format==1{76}else{80};
        assert_eq!(&c[84..],&legacy[header..]);
    }
}
#[test]fn universal_partial_and_terminal_windows(){
    use negrodroid_core::unified_executable_wire as w;
    for (mut b,format,section,size) in [(elf_image(),1,1,32),(pe_image(),2,0,512)]{
        b[513]=0x0f;let c=w::window(&b,format,section,0,2,0).unwrap();
        assert_eq!(&c[6..12],&[2,2,0,0,0,0]);
        assert_eq!(wire_u64(&c,44),size-1);assert_eq!(wire_u64(&c,52),0);
        assert_eq!([60,64,68,72].map(|p|wire_u32(&c,p)),[2,1,1,2]);
        let c=w::window(&b,format,section,size-4,4,0).unwrap();
        assert_eq!(c[8],0);assert_eq!(wire_u64(&c,44),0);
    }
}
#[test]fn universal_rejects_wrong_format_bounds_and_state(){
    use negrodroid_core::unified_executable_wire as w;
    let b=elf_image();
    assert!(w::window(&b,2,1,0,1,0).is_err());
    assert!(w::window(&b,0,1,0,1,0).is_err());
    assert!(w::window(&b,1,2,0,1,0).is_err());
    assert!(w::window(&b,1,1,31,2,0).is_err());
    assert!(w::window(&b,1,1,0,4097,0).is_err());
    assert!(w::window(&b,1,1,0,1,3).is_err());
    assert!(w::catalog(&[]).is_err());assert!(w::catalog(&vec![0;w::MAX_SNAPSHOT+1]).is_err());
    assert!(w::catalog(b"MZ\0\0").is_err());
}
#[test]fn universal_arm_state_and_snapshot_determinism(){
    use negrodroid_core::unified_executable_wire as w;
    let mut b=pe_image();put(&mut b,132,2,0xaa64);
    b[512..516].copy_from_slice(&[0x1f,0x20,3,0xd5]);let before=b.clone();
    assert_eq!(w::catalog(&b).unwrap()[6],5);
    let c=w::window(&b,2,0,0,4,0).unwrap();assert_eq!(c[6],5);
    assert_eq!(c,w::window(&b,2,0,0,4,0).unwrap());
    assert!(w::window(&b,2,0,0,4,1).is_err());assert_eq!(b,before);
}

fn elf_with_symbols()->Vec<u8>{
    let mut b=elf_image();put(&mut b,60,2,5);
    for (at,n,v) in [(372,4,3),(392,8,768),(400,8,16),(416,8,1),
        (436,4,2),(456,8,800),(464,8,96),(472,4,3),(476,4,1),(480,8,8),(488,8,24)]{put(&mut b,at,n,v);}
    b[768..784].copy_from_slice(b"\0alpha\0beta\0xyz\0");
    for (i,name,value,size,kind,section) in [(1,1,0x1004,4,0x12,1),(2,7,0x101f,2,0x12,1),(3,12,0x1008,0,0x12,1)]{
        let at=800+i*24;put(&mut b,at,4,name);b[at+4]=kind;put(&mut b,at+6,2,section);put(&mut b,at+8,8,value);put(&mut b,at+16,8,size);
    }
    b
}
fn pe_with_symbols()->Vec<u8>{
    let mut b=pe_image();b.resize(1200,0);put(&mut b,140,4,1024);put(&mut b,144,4,4);
    for (i,name,value,section,kind,aux) in [(0,*b"alpha\0\0\0",17,1,0x20,1),(2,*b"beta\0\0\0\0",512,1,0x20,0),(3,*b"other\0\0\0",0,2,0x20,0)]{
        let at=1024+i*18;b[at..at+8].copy_from_slice(&name);put(&mut b,at+8,4,value);put(&mut b,at+12,2,section);put(&mut b,at+14,2,kind);b[at+16]=2;b[at+17]=aux;
    }
    b[1042..1060].fill(0xff);put(&mut b,1096,4,4);b
}
#[test]fn elf_symbol_navigation_preserves_extent_and_source(){
    use negrodroid_core::symbol_navigation as n;
    let b=elf_with_symbols();let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert_eq!(x.elf_tables().unwrap(),vec![n::ElfTable{section:4,dynamic:false}]);
    let p=x.elf_page(4,0,2).unwrap();assert_eq!(p.total,4);assert_eq!(p.next,Some(2));
    assert_eq!(p.entries[0].mapping,n::Mapping::Rejected(n::Exclusion::NotFunction));
    assert_eq!(p.entries[1].name,n::Name::Bytes(b"alpha".to_vec()));
    assert_eq!(p.entries[1].source,n::Source::Elf{table:4,index:1});
    assert_eq!(p.entries[1].mapping,n::Mapping::Candidate(n::Location{section:u::SectionId::Elf(1),relative:4,file_offset:516,coordinates:u::Coordinates::Elf{virtual_address:0x1004},declared_size:Some(4)}));
    let p=x.elf_page(4,2,2).unwrap();assert_eq!(p.next,None);
    assert_eq!(p.entries[0].mapping,n::Mapping::Rejected(n::Exclusion::ExtentOutsideRegion));
    assert!(matches!(p.entries[1].mapping,n::Mapping::Candidate(n::Location{declared_size:None,..})));
    assert!(x.coff_next(1).is_err());
}
#[test]fn coff_symbol_navigation_preserves_record_and_preferred_address(){
    use negrodroid_core::symbol_navigation as n;
    let b=pe_with_symbols();let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert!(x.elf_tables().is_err());let p=x.coff_next(1).unwrap();assert_eq!(p.total,4);assert_eq!(p.next,Some(2));
    assert_eq!(p.entries[0].source,n::Source::Coff{record:0});
    assert_eq!(p.entries[0].mapping,n::Mapping::Candidate(n::Location{section:u::SectionId::Pe(0),relative:17,file_offset:529,coordinates:u::Coordinates::Pe{rva:0x1011,preferred_va:0x140001011},declared_size:None}));
    let p=x.coff_next(2).unwrap();assert_eq!(p.next,None);
    assert_eq!(p.entries[0].mapping,n::Mapping::Rejected(n::Exclusion::OutsideRegion));
    assert_eq!(p.entries[1].mapping,n::Mapping::Rejected(n::Exclusion::NonExecutableSection));
}
#[test]fn symbol_navigation_distinguishes_stripped_and_malformed(){
    use negrodroid_core::symbol_navigation as n;
    let b=pe_image();let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert!(x.coff_next(1).unwrap().entries.is_empty());
    let b=elf_image();let x=n::Inspector::open(&b,Cancellation::default()).unwrap();assert!(x.elf_tables().unwrap().is_empty());
    let mut b=pe_with_symbols();put(&mut b,144,4,u32::MAX as u64);
    assert!(n::Inspector::open(&b,Cancellation::default()).is_err());
}
#[test]fn symbol_navigation_special_non_function_and_alignment(){
    use negrodroid_core::symbol_navigation as n;
    let mut b=pe_with_symbols();put(&mut b,132,2,0xaa64);
    let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert_eq!(x.coff_next(1).unwrap().entries[0].mapping,n::Mapping::Rejected(n::Exclusion::Unaligned));
    put(&mut b,1036,2,0);let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert_eq!(x.coff_next(1).unwrap().entries[0].mapping,n::Mapping::Rejected(n::Exclusion::UndefinedOrSpecial));
    put(&mut b,1038,2,0);let mut x=n::Inspector::open(&b,Cancellation::default()).unwrap();
    assert_eq!(x.coff_next(1).unwrap().entries[0].mapping,n::Mapping::Rejected(n::Exclusion::NotFunction));
}
#[test]fn symbol_navigation_cancellation_and_limits(){
    use negrodroid_core::symbol_navigation as n;
    let b=pe_with_symbols();let c=Cancellation::default();let mut x=n::Inspector::open(&b,c.clone()).unwrap();
    assert!(x.coff_next(n::MAX_PAGE+1).is_err());c.cancel();
    assert_eq!(x.coff_next(1).unwrap_err().kind(),io::ErrorKind::Interrupted);
    assert!(n::Inspector::open(&[],Cancellation::default()).is_err());
    assert!(n::Inspector::open(&vec![0;n::MAX_INPUT+1],Cancellation::default()).is_err());
}

#[test]fn symbol_wire_catalog_identity(){
    use negrodroid_core::symbol_navigation_wire as w;
    let b=elf_with_symbols();let c=w::catalog(&b).unwrap();
    assert_eq!(&c[..8],b"NDSC\x01\x01\x02\0");
    assert_eq!([8,12,16].map(|p|wire_u32(&c,p)),[b.len() as u32,1,4]);
    assert_eq!(&c[20..],&[0,0,0,0]);
    let mut b=b;put(&mut b,436,4,11);
    assert_eq!(&w::catalog(&b).unwrap()[20..],&[1,0,0,0]);
    let b=pe_image();let c=w::catalog(&b).unwrap();
    assert_eq!(&c[..8],b"NDSC\x01\x02\x02\0");
    assert_eq!(wire_u32(&c,12),1);assert_eq!(&c[16..],&[0;8]);
    let b=elf_image();assert_eq!(w::catalog(&b).unwrap().len(),16);
}
#[test]fn symbol_wire_elf_candidate_and_rejected(){
    use negrodroid_core::symbol_navigation_wire as w;
    let b=elf_with_symbols();let c=w::page(&b,1,4,1,1).unwrap();
    assert_eq!(&c[..8],b"NDSP\x01\x01\x01\0");
    assert_eq!([8,12].map(|p|wire_u32(&c,p)),[4,1]);
    assert_eq!([16,24,32].map(|p|wire_u64(&c,p)),[1,4,2]);
    assert_eq!([40,48].map(|p|wire_u64(&c,p)),[1,0x1004]);
    assert_eq!(&c[56..60],&[0,1,1,0]);
    assert_eq!([60,64,68].map(|p|wire_u32(&c,p)),[5,1,0]);
    assert_eq!([72,80,88,96].map(|p|wire_u64(&c,p)),[4,516,0x1004,4]);
    assert_eq!(&c[104..],b"alpha");
    let c=w::page(&b,1,4,2,1).unwrap();assert_eq!(&c[56..60],&[5,1,0,0]);assert!(c[64..104].iter().all(|&v|v==0));assert_eq!(&c[104..],b"beta");
    let c=w::page(&b,1,4,3,1).unwrap();assert_eq!(c[6],0);assert_eq!(c[58],0);assert_eq!(wire_u64(&c,96),0);
}
#[test]fn symbol_wire_coff_proven_cursor_and_coordinates(){
    use negrodroid_core::symbol_navigation_wire as w;
    let b=pe_with_symbols();let c=w::page(&b,2,0,0,1).unwrap();
    assert_eq!(&c[..8],b"NDSP\x01\x02\x01\0");
    assert_eq!([16,24,32].map(|p|wire_u64(&c,p)),[0,4,2]);
    assert_eq!(&c[56..60],&[0,1,0,0]);assert_eq!(wire_u32(&c,64),0);assert_eq!(wire_u32(&c,68),0x1011);
    assert_eq!([72,80,88,96].map(|p|wire_u64(&c,p)),[17,529,0x140001011,0]);
    assert_eq!(&c[104..],b"alpha");
    assert!(w::page(&b,2,0,1,1).is_err());
    let c=w::page(&b,2,0,2,2).unwrap();assert_eq!(c[6],0);assert_eq!(wire_u32(&c,12),2);assert_eq!(c[56],4);
    let c=w::page(&b,2,0,4,1).unwrap();assert_eq!(c.len(),40);assert_eq!(wire_u32(&c,12),0);
    assert!(w::page(&b,2,0,5,1).is_err());
}
#[test]fn symbol_wire_bounds_and_raw_name_preservation(){
    use negrodroid_core::symbol_navigation_wire as w;
    let mut b=elf_with_symbols();b[769]=0xff;
    let c=w::page(&b,1,4,1,1).unwrap();assert_eq!(&c[104..],&[0xff,b'l',b'p',b'h',b'a']);
    assert!(w::page(&b,2,0,0,1).is_err());assert!(w::page(&b,1,4,0,129).is_err());
    assert!(w::page(&b,1,4,0,0).is_err());assert!(w::page(&b,1,1,0,1).is_err());
    let b=pe_image();assert!(w::page(&b,2,0,w::MAX_COFF_CURSOR+1,1).is_err());
    assert!(w::page(&b,2,1,0,1).is_err());assert_eq!(w::page(&b,2,0,0,128).unwrap().len(),40);
    assert!(w::catalog(&[]).is_err());
}
