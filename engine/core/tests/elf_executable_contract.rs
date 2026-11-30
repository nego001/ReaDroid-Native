use negrodroid_core::{Cancellation,ReadSession,elf_executable as e,instruction_route as r};
use std::io::{self,Cursor};
fn put(b:&mut[u8],at:usize,n:usize,v:u64){b[at..at+n].copy_from_slice(&v.to_le_bytes()[..n]);}
fn image(w:usize,machine:u64)->Vec<u8>{
    let (h,pw,sw)=if w==4{(52,32,40)}else{(64,56,64)};
    let ph=h;let sh=ph+pw*2;
    let mut b=vec![0;1024];b[..4].copy_from_slice(b"\x7fELF");b[4]=if w==4{1}else{2};b[5]=1;b[6]=1;
    for (at,n,v) in [(16,2,3),(18,2,machine),(20,4,1),(24,w,0x1000),(24+w,w,ph as u64),(24+2*w,w,sh as u64),(h-12,2,h as u64),(h-10,2,pw as u64),(h-8,2,2),(h-6,2,sw as u64),(h-4,2,4)]{put(&mut b,at,n,v);}
    let fields=if w==4{vec![(0,4,1),(4,4,512),(8,4,0x1000),(16,4,128),(20,4,192),(24,4,5),(28,4,512)]}
        else{vec![(0,4,1),(4,4,5),(8,8,512),(16,8,0x1000),(32,8,128),(40,8,192),(48,8,512)]};
    for (at,n,v) in fields{put(&mut b,ph+at,n,v);}
    for (idx,kind,flags,address,offset,size) in [(1,1,6,0x1000,512,32),(2,1,2,0x1020,544,32),(3,8,6,0x1080,640,32)]{
        let at=sh+idx*sw;
        for (off,n,v) in [(4,4,kind),(8,w,flags),(8+w,w,address),(8+2*w,w,offset),(8+3*w,w,size),(16+4*w,w,4)]{put(&mut b,at+off,n,v);}
    }
    b[512..544].fill(0x90);b
}
fn session(b:&[u8],budget:u64,c:Cancellation)->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,budget,c)}
fn open(b:&[u8])->e::Inspector<Cursor<&[u8]>>{e::Inspector::open(session(b,300000,Cancellation::default())).unwrap()}
#[test]fn exact_executable_section_only(){
    for (w,m,a) in [(4,3,r::Architecture::X86),(8,62,r::Architecture::X64)]{
        let b=image(w,m);let mut x=open(&b);
        assert_eq!(x.selection(),r::Selection::Exact(a));
        assert_eq!(x.regions(),&[e::Region{section:1,file_offset:512,address:0x1000,size:32}]);
        assert_eq!(x.rejected(),&[e::Rejected{section:3,reason:e::Exclusion::NotCodeSection}]);
        let v=x.read(1,16,16,None).unwrap();
        assert_eq!((v.architecture,v.address,v.file_offset,v.remaining),(a,0x1010,528,0));assert_eq!(v.bytes,vec![0x90;16]);
        assert!(x.read(2,0,1,None).is_err());assert!(x.read(3,0,1,None).is_err());
    }
}
#[test]fn range_and_budget_rejections(){
    let b=image(8,62);let mut x=open(&b);let before=x.remaining_budget();
    for (off,len) in [(0,0),(0,4097),(31,2),(32,1),(u64::MAX,1)]{assert_eq!(x.read(1,off,len,None).unwrap_err().kind(),io::ErrorKind::InvalidInput);}
    assert_eq!(before,x.remaining_budget());
    x.read(1,0,1,None).unwrap();assert_eq!(before-1,x.remaining_budget());
}
#[test]fn mapping_must_be_executable(){
    let mut b=image(8,62);put(&mut b,64+4,4,4);
    let x=open(&b);assert!(x.regions().is_empty());assert_eq!(x.rejected()[0].reason,e::Exclusion::NonExecutableMapping);
}
#[test]fn mapping_must_agree_with_section_offset(){
    let mut b=image(8,62);put(&mut b,176+64+24,8,516);
    let x=open(&b);assert!(x.regions().is_empty());assert_eq!(x.rejected()[0].reason,e::Exclusion::NotMapped);
}
#[test]fn overlapping_loads_are_ambiguous(){
    let mut b=image(8,62);let ph=b[64..120].to_vec();b[120..176].copy_from_slice(&ph);
    let x=open(&b);assert!(x.regions().is_empty());assert_eq!(x.rejected()[0].reason,e::Exclusion::AmbiguousMapping);
}
#[test]fn overlapping_executable_sections_are_rejected(){
    let mut b=image(8,62);let sh=176+2*64;put(&mut b,sh+8,8,6);put(&mut b,sh+16,8,0x1010);put(&mut b,sh+24,8,528);
    let x=open(&b);assert!(x.regions().is_empty());
    assert_eq!(x.rejected()[0].reason,e::Exclusion::AmbiguousMapping);assert_eq!(x.rejected()[1].reason,e::Exclusion::AmbiguousMapping);
}
#[test]fn arm_state_and_alignment(){
    let b=image(4,40);let mut x=open(&b);assert_eq!(x.selection(),r::Selection::ArmStateRequired);
    assert!(x.read(1,0,4,None).is_err());assert!(x.read(1,2,4,Some(r::ArmState::Arm)).is_err());
    assert_eq!(x.read(1,2,2,Some(r::ArmState::Thumb)).unwrap().architecture,r::Architecture::Thumb);
    assert_eq!(x.read(1,0,4,Some(r::ArmState::Arm)).unwrap().architecture,r::Architecture::A32);
    let b=image(8,183);let mut x=open(&b);assert!(x.read(1,0,2,None).is_err());assert_eq!(x.read(1,0,4,None).unwrap().architecture,r::Architecture::A64);
}
#[test]fn no_automatic_fallback_for_stripped_or_compressed(){
    let mut b=image(8,62);put(&mut b,176+64+8,8,0x806);let x=open(&b);assert!(x.regions().is_empty());
    let mut b=image(8,62);put(&mut b,40,8,0);put(&mut b,60,2,0);let x=open(&b);assert!(x.regions().is_empty());
}
#[test]fn invalid_header_machine_type_and_order(){
    for (at,n,v) in [(0,1,0),(18,2,999),(18,2,3),(16,2,1),(5,1,2)]{
        let mut b=image(8,62);put(&mut b,at,n,v);assert!(e::Inspector::open(session(&b,300000,Cancellation::default())).is_err());
    }
}
#[test]fn cancellation_and_exact_budget(){
    let b=image(8,62);let c=Cancellation::default();let mut x=e::Inspector::open(session(&b,64+2*56+4*64+4,c.clone())).unwrap();
    assert_eq!(x.remaining_budget(),4);assert!(x.read(1,0,5,None).is_err());assert_eq!(x.remaining_budget(),4);
    x.read(1,0,4,None).unwrap();assert_eq!(x.remaining_budget(),0);
    c.cancel();assert_eq!(x.read(1,0,1,None).unwrap_err().kind(),io::ErrorKind::Interrupted);
}

#[test]fn decoded_window_preserves_virtual_and_file_coordinates(){
    let b=image(8,62);let mut x=open(&b);
    let w=x.decode_window(1,4,8,None).unwrap();
    assert_eq!((w.section,w.relative,w.file_offset,w.address),(1,4,516,0x1004));
    assert_eq!((w.requested,w.consumed,w.rows),(8,8,8));
    assert_eq!(w.stop,e::WindowStop::Complete);
    assert_eq!((w.section_remaining,w.next_relative),(20,Some(12)));
    assert_eq!(w.metadata(),negrodroid_core::instruction_metadata::encode(r::Architecture::X64,0x1004,&[0x90;8]).unwrap());
    assert_eq!(w.operands(),negrodroid_core::instruction_operand_wire::encode(r::Architecture::X64,0x1004,&[0x90;8]).unwrap());
}
#[test]fn complete_at_section_end_has_no_continuation(){
    let b=image(8,62);let mut x=open(&b);
    let w=x.decode_window(1,24,8,None).unwrap();
    assert_eq!((w.section_remaining,w.next_relative),(0,None));
}
#[test]fn truncated_window_does_not_skip_unconsumed_bytes(){
    let mut b=image(8,62);b[512..514].copy_from_slice(&[0x90,0x0f]);
    let mut x=open(&b);let w=x.decode_window(1,0,2,None).unwrap();
    assert_eq!((w.stop,w.consumed,w.rows),(e::WindowStop::Truncated,1,1));
    assert_eq!((w.section_remaining,w.next_relative),(31,None));
}
#[test]fn unsupported_window_does_not_advance(){
    let mut b=image(8,62);b[512..515].copy_from_slice(&[0x90,0x66,0x66]);
    let mut x=open(&b);let w=x.decode_window(1,0,3,None).unwrap();
    assert_eq!((w.stop,w.consumed,w.rows),(e::WindowStop::Unsupported,1,1));
    assert_eq!((w.section_remaining,w.next_relative),(31,None));
}
#[test]fn arm_unknown_rows_are_preserved(){
    let mut b=image(8,183);b[512..520].copy_from_slice(&[0x1f,0x20,3,0xd5,255,255,255,255]);
    let mut x=open(&b);let w=x.decode_window(1,0,8,None).unwrap();
    assert_eq!((w.architecture,w.rows,w.consumed),(r::Architecture::A64,2,8));
    assert_eq!(w.stop,e::WindowStop::Complete);
    assert_eq!(&w.metadata()[40..42],&[0,0]);
    assert_eq!(w.operands()[41],1);
}
#[test]fn all_five_modes_use_declared_machine_and_explicit_state(){
    for (width,machine,state,arch,bytes) in [
        (4,3,None,r::Architecture::X86,&[0x90][..]),
        (8,62,None,r::Architecture::X64,&[0x90][..]),
        (4,40,Some(r::ArmState::Arm),r::Architecture::A32,&[0,0xf0,0x20,0xe3][..]),
        (4,40,Some(r::ArmState::Thumb),r::Architecture::Thumb,&[0,0xbf][..]),
        (8,183,None,r::Architecture::A64,&[0x1f,0x20,3,0xd5][..])
    ]{
        let mut b=image(width,machine);b[512..512+bytes.len()].copy_from_slice(bytes);
        let mut x=open(&b);let w=x.decode_window(1,0,bytes.len(),state).unwrap();
        assert_eq!((w.architecture,w.rows,w.stop),(arch,1,e::WindowStop::Complete));
    }
}
#[test]fn one_snapshot_charges_budget_once(){
    let b=image(8,62);let c=Cancellation::default();
    let mut x=e::Inspector::open(session(&b,64+2*56+4*64+4,c.clone())).unwrap();
    assert_eq!(x.remaining_budget(),4);
    x.decode_window(1,0,4,None).unwrap();
    assert_eq!(x.remaining_budget(),0);
    assert!(x.decode_window(1,4,1,None).is_err());
    c.cancel();assert_eq!(x.decode_window(1,4,1,None).unwrap_err().kind(),io::ErrorKind::Interrupted);
}
#[test]fn rejects_non_executable_and_unresolved_state_before_read(){
    let b=image(4,40);let mut x=open(&b);let budget=x.remaining_budget();
    assert!(x.decode_window(1,0,4,None).is_err());
    assert!(x.decode_window(2,0,4,Some(r::ArmState::Arm)).is_err());
    assert!(x.decode_window(1,2,4,Some(r::ArmState::Arm)).is_err());
    assert_eq!(x.remaining_budget(),budget);
}

fn wire_u32(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn wire_u64(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
#[test]fn catalog_wire_is_explicit_and_bounded(){
    use negrodroid_core::elf_explorer_wire as w;
    let b=image(8,62);let c=w::catalog(&b).unwrap();
    assert_eq!(&c[..8],b"NDEL\x01\x02\x00\x00");
    assert_eq!((wire_u32(&c,8),wire_u32(&c,12),wire_u32(&c,16)),(1024,1,1));
    assert_eq!((wire_u32(&c,20),wire_u64(&c,24),wire_u64(&c,32),wire_u64(&c,40)),(1,512,0x1000,32));
    assert_eq!(wire_u32(&c,48),3);assert_eq!(&c[52..],&[1,0,0,0]);
    assert_eq!(c.len(),56);
}
#[test]fn window_wire_retains_raw_snapshot_and_both_protocols(){
    use negrodroid_core::elf_explorer_wire as w;
    let b=image(8,62);let c=w::window(&b,1,4,8,0).unwrap();
    assert_eq!(&c[..8],b"NDEW\x01\x02\x00\x01");
    assert_eq!(wire_u32(&c,8),1);
    assert_eq!([12,20,28,36,44].map(|p|wire_u64(&c,p)),[4,516,0x1004,20,12]);
    assert_eq!([52,56,60,64].map(|p|wire_u32(&c,p)),[8,8,8,8]);
    let m=wire_u32(&c,68) as usize;let o=wire_u32(&c,72) as usize;
    assert_eq!(c.len(),76+8+m+o);assert_eq!(&c[76..84],&b[516..524]);
    assert_eq!(&c[84..84+m],negrodroid_core::instruction_metadata::encode(r::Architecture::X64,0x1004,&b[516..524]).unwrap());
    assert_eq!(&c[84+m..],negrodroid_core::instruction_operand_wire::encode(r::Architecture::X64,0x1004,&b[516..524]).unwrap());
}
#[test]fn partial_wire_never_claims_continuation(){
    use negrodroid_core::elf_explorer_wire as w;
    let mut b=image(8,62);b[512..514].copy_from_slice(&[0x90,0x0f]);
    let c=w::window(&b,1,0,2,0).unwrap();
    assert_eq!(&c[..8],b"NDEW\x01\x02\x02\x00");
    assert_eq!(wire_u64(&c,36),31);assert_eq!(wire_u64(&c,44),0);
    assert_eq!([52,56,60,64].map(|p|wire_u32(&c,p)),[2,1,1,2]);
}
#[test]fn wire_rejects_invalid_source_and_requests(){
    use negrodroid_core::elf_explorer_wire as w;
    let b=image(8,62);
    assert!(w::catalog(&[]).is_err());
    assert!(w::catalog(&vec![0;w::MAX_SNAPSHOT+1]).is_err());
    assert!(w::window(&b,2,0,1,0).is_err());
    assert!(w::window(&b,1,31,2,0).is_err());
    assert!(w::window(&b,1,0,4097,0).is_err());
    assert!(w::window(&b,1,0,1,3).is_err());
    let arm=image(4,40);
    assert_eq!(w::catalog(&arm).unwrap()[5],6);
    assert!(w::window(&arm,1,0,4,0).is_err());
}
#[test]fn final_window_and_snapshot_are_deterministic(){
    use negrodroid_core::elf_explorer_wire as w;
    let b=image(8,62);let before=b.clone();
    let a=w::window(&b,1,24,8,0).unwrap();
    assert_eq!(a[7],0);assert_eq!(wire_u64(&a,36),0);
    assert_eq!(a,w::window(&b,1,24,8,0).unwrap());
    assert_eq!(b,before);
}
