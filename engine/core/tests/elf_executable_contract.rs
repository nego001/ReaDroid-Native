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
