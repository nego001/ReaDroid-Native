use negrodroid_core::{Cancellation,ReadSession,pe_executable as p,instruction_route as r};
use std::io::{self,Cursor};
fn w16(b:&mut[u8],i:usize,v:u16){b[i..i+2].copy_from_slice(&v.to_le_bytes());}
fn w32(b:&mut[u8],i:usize,v:u32){b[i..i+4].copy_from_slice(&v.to_le_bytes());}
fn w64(b:&mut[u8],i:usize,v:u64){b[i..i+8].copy_from_slice(&v.to_le_bytes());}
const PE:usize=128;const OPT:usize=PE+24;
fn fixture(plus:bool)->(Vec<u8>,usize){
    let mut b=vec![0;1024];
    b[..2].copy_from_slice(b"MZ");w32(&mut b,60,PE as u32);
    b[PE..PE+4].copy_from_slice(b"PE\0\0");w16(&mut b,PE+4,if plus{0x8664}else{0x14c});
    w16(&mut b,PE+6,2);let min=if plus{112}else{96};let size=min+16;
    w16(&mut b,PE+20,size as u16);w16(&mut b,PE+22,2);
    w16(&mut b,OPT,if plus{0x20b}else{0x10b});w32(&mut b,OPT+16,0x1000);
    if plus{w64(&mut b,OPT+24,0x140000000)}else{w32(&mut b,OPT+28,0x400000)}
    w32(&mut b,OPT+32,4096);w32(&mut b,OPT+36,512);w32(&mut b,OPT+56,0x3000);w32(&mut b,OPT+60,512);
    w32(&mut b,OPT+min-4,2);w32(&mut b,OPT+min+8,0x1000);w32(&mut b,OPT+min+12,8);
    let tab=OPT+size;
    b[tab..tab+5].copy_from_slice(b".text");w32(&mut b,tab+8,600);w32(&mut b,tab+12,0x1000);
    w32(&mut b,tab+16,512);w32(&mut b,tab+20,512);w32(&mut b,tab+36,0x60000020);
    b[tab+40..tab+44].copy_from_slice(b".bss");w32(&mut b,tab+48,100);w32(&mut b,tab+52,0x2000);
    (b,tab)
}

fn session(b:&[u8],budget:u64,c:Cancellation)->ReadSession<Cursor<&[u8]>>{ReadSession::new(Cursor::new(b),b.len() as u64,budget,c)}
fn open(b:&[u8])->p::Inspector<Cursor<&[u8]>>{p::Inspector::open(session(b,8192,Cancellation::default())).unwrap()}
#[test]fn both_classes_and_coordinate_systems(){
    for (plus,arch,base) in [(false,r::Architecture::X86,0x400000),(true,r::Architecture::X64,0x140000000)]{
        let (mut b,_)=fixture(plus);b[512..1024].fill(0x90);
        let mut x=open(&b);
        assert_eq!(x.selection(),r::Selection::Exact(arch));
        assert_eq!(x.regions(),&[p::Region{section:0,name:*b".text\0\0\0",rva:0x1000,address:base+0x1000,file_offset:512,size:512}]);
        let v=x.read(0,4,8,None).unwrap();
        assert_eq!((v.architecture,v.rva,v.address,v.file_offset,v.remaining),(arch,0x1004,base+0x1004,516,500));
        assert_eq!(v.bytes,[0x90;8]);assert!(x.read(1,0,1,None).is_err());
    }
}
#[test]fn raw_padding_and_virtual_zero_fill_are_excluded(){
    let (mut b,t)=fixture(true);w32(&mut b,t+8,16);
    let mut x=open(&b);assert_eq!(x.regions()[0].size,16);
    assert!(x.read(0,15,2,None).is_err());
    assert_eq!(x.read(0,15,1,None).unwrap().remaining,0);
    let (b,_)=fixture(true);let mut x=open(&b);
    assert!(x.read(0,511,2,None).is_err());assert!(x.read(0,512,1,None).is_err());
}
#[test]fn execute_flag_without_code_is_rejected(){
    let (mut b,t)=fixture(true);w32(&mut b,t+36,0x60000040);
    let x=open(&b);assert!(x.regions().is_empty());assert_eq!(x.rejected(),&[p::Rejected{section:0,reason:p::Exclusion::NotCode}]);
    w32(&mut b,t+36,0x600000a0);assert_eq!(open(&b).rejected()[0].reason,p::Exclusion::NotCode);
    w32(&mut b,t+36,0x40000020);let x=open(&b);assert!(x.regions().is_empty()&&x.rejected().is_empty());
}
#[test]fn no_file_backed_virtual_extent(){
    let (mut b,t)=fixture(false);w32(&mut b,t+8,0);
    assert_eq!(open(&b).rejected()[0].reason,p::Exclusion::NoFileBackedVirtualBytes);
    w32(&mut b,t+8,16);w32(&mut b,t+16,0);
    assert_eq!(open(&b).rejected()[0].reason,p::Exclusion::NoFileBackedVirtualBytes);
}
#[test]fn range_and_budget_checks(){
    let (b,_)=fixture(true);let mut x=open(&b);let before=x.remaining_budget();
    for (off,len) in [(0,0),(0,4097),(511,2),(512,1),(u64::MAX,1)]{assert_eq!(x.read(0,off,len,None).unwrap_err().kind(),io::ErrorKind::InvalidInput);}
    assert_eq!(before,x.remaining_budget());x.read(0,0,4,None).unwrap();assert_eq!(before-4,x.remaining_budget());
}
#[test]fn arm_state_and_alignment(){
    let (mut b,_)=fixture(false);w16(&mut b,PE+4,0x1c0);
    let mut x=open(&b);assert_eq!(x.selection(),r::Selection::ArmStateRequired);
    assert!(x.read(0,0,4,None).is_err());assert!(x.read(0,2,4,Some(r::ArmState::Arm)).is_err());
    assert_eq!(x.read(0,0,4,Some(r::ArmState::Arm)).unwrap().architecture,r::Architecture::A32);
    assert_eq!(x.read(0,2,2,Some(r::ArmState::Thumb)).unwrap().architecture,r::Architecture::Thumb);
    w16(&mut b,PE+4,0x1c4);assert_eq!(open(&b).read(0,0,2,None).unwrap().architecture,r::Architecture::Thumb);
    let (mut b,_)=fixture(true);w16(&mut b,PE+4,0xaa64);
    let mut x=open(&b);assert!(x.read(0,0,2,None).is_err());assert_eq!(x.read(0,0,4,None).unwrap().architecture,r::Architecture::A64);
}
#[test]fn unsupported_machine_class_or_non_image(){
    for (plus,machine,flags) in [(true,0x14c,2),(false,0x8664,2),(true,0x9999,2),(true,0x8664,0)]{
        let (mut b,_)=fixture(plus);w16(&mut b,PE+4,machine);w16(&mut b,PE+22,flags);
        assert!(p::Inspector::open(session(&b,8192,Cancellation::default())).is_err());
    }
}
#[test]fn preferred_image_address_overflow(){
    let (mut b,_)=fixture(true);w64(&mut b,OPT+24,u64::MAX-1);
    assert!(p::Inspector::open(session(&b,8192,Cancellation::default())).is_err());
    let (mut b,_)=fixture(false);w32(&mut b,OPT+28,0xfffff000);
    assert!(p::Inspector::open(session(&b,8192,Cancellation::default())).is_err());
}
#[test]fn structural_overlaps_and_header_raw_ranges_fail_closed(){
    let (mut b,t)=fixture(false);w32(&mut b,t+20,511);
    assert!(p::Inspector::open(session(&b,8192,Cancellation::default())).is_err());
    let (mut b,t)=fixture(false);w32(&mut b,t+52,0x1100);
    assert!(p::Inspector::open(session(&b,8192,Cancellation::default())).is_err());
}
#[test]fn exact_budget_and_cancellation(){
    let (b,_)=fixture(true);let c=Cancellation::default();
    let mut x=p::Inspector::open(session(&b,64+24+128+80+4,c.clone())).unwrap();
    assert_eq!(x.remaining_budget(),4);assert!(x.read(0,0,5,None).is_err());
    assert_eq!(x.remaining_budget(),4);x.read(0,0,4,None).unwrap();assert_eq!(x.remaining_budget(),0);
    c.cancel();assert_eq!(x.read(0,4,1,None).unwrap_err().kind(),io::ErrorKind::Interrupted);
}
