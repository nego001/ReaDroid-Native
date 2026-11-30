use negrodroid_core::{instruction_route as route,elf_structure as elf,pe_structure as pe,a32_decode as a32,aarch64_decode as a64,thumb_decode as thumb,x86_decode as x86};
use route::{Architecture as A,ArmState as S,Selection as R,RouteError as E,Page,DecodeError as D};
fn elf_header(machine:u16,class:elf::Class,order:elf::Order,flags:u32)->elf::Verdict{
    elf::Verdict::Checked(elf::Image{class,order,kind:2,machine,entry:0,flags,section_names:None,segments:vec![],sections:vec![]})
}
fn pe_header(machine:u16,kind:pe::Kind)->pe::Verdict{
    pe::Verdict::Checked(pe::Image{kind,machine,characteristics:0,entry_rva:0,image_base:0,image_size:0,header_size:0,section_alignment:0,file_alignment:0,directories:vec![],sections:vec![]})
}
#[test]fn elf_declared_machine_matrix(){
    use elf::{Class::*,Order::*};
    for (machine,class,selection) in [(3,Elf32,R::Exact(A::X86)),(62,Elf64,R::Exact(A::X64)),(40,Elf32,R::ArmStateRequired),(183,Elf64,R::Exact(A::A64))]{
        assert_eq!(route::select_elf(&elf_header(machine,class,Little,0)),Ok(selection));
        let wrong=if class==Elf32{Elf64}else{Elf32};
        assert_eq!(route::select_elf(&elf_header(machine,wrong,Little,0)),Err(E::ClassMismatch));
        assert_eq!(route::select_elf(&elf_header(machine,class,Big,0)),Err(E::UnsupportedByteOrder));
    }
    assert_eq!(route::select_elf(&elf_header(40,Elf32,Little,0x0080_0000)),Err(E::UnsupportedByteOrder));
}
#[test]fn pe_declared_machine_matrix(){
    use pe::Kind::*;
    for (machine,kind,selection) in [(0x14c,Pe32,R::Exact(A::X86)),(0x8664,Pe32Plus,R::Exact(A::X64)),(0x1c0,Pe32,R::ArmStateRequired),(0x1c2,Pe32,R::Exact(A::Thumb)),(0x1c4,Pe32,R::Exact(A::Thumb)),(0xaa64,Pe32Plus,R::Exact(A::A64))]{
        assert_eq!(route::select_pe(&pe_header(machine,kind)),Ok(selection));
        let wrong=if kind==Pe32{Pe32Plus}else{Pe32};
        assert_eq!(route::select_pe(&pe_header(machine,wrong)),Err(E::ClassMismatch));
    }
}
#[test]fn unknown_and_hybrid_machines(){
    for machine in [0,8,21,243,0xffff]{assert_eq!(route::select_elf(&elf_header(machine,elf::Class::Elf64,elf::Order::Little,0)),Err(E::UnsupportedMachine));}
    for machine in [0,0xa641,0xa64e,0x5064,0xffff]{assert_eq!(route::select_pe(&pe_header(machine,pe::Kind::Pe32Plus)),Err(E::UnsupportedMachine));}
}
#[test]fn unchecked_headers_are_not_routes(){
    assert_eq!(route::select_elf(&elf::Verdict::Malformed(elf::Issue::Signature)),Err(E::UnverifiedHeader));
    assert_eq!(route::select_elf(&elf::Verdict::Unsupported(elf::Unsupported::ExtendedNumbering)),Err(E::UnverifiedHeader));
    assert_eq!(route::select_pe(&pe::Verdict::Malformed(pe::Issue::Signature)),Err(E::UnverifiedHeader));
    assert_eq!(route::select_pe(&pe::Verdict::Unsupported(pe::Unsupported::OptionalMagic)),Err(E::UnverifiedHeader));
}
#[test]fn arm_state_is_explicit(){
    assert_eq!(route::resolve(R::ArmStateRequired,None),Err(E::ArmStateRequired));
    assert_eq!(route::resolve(R::ArmStateRequired,Some(S::Arm)),Ok(A::A32));
    assert_eq!(route::resolve(R::ArmStateRequired,Some(S::Thumb)),Ok(A::Thumb));
    for a in [A::X86,A::X64,A::A32,A::Thumb,A::A64]{
        assert_eq!(route::resolve(R::Exact(a),None),Ok(a));
        assert_eq!(route::resolve(R::Exact(a),Some(S::Arm)),if a==A::A32{Ok(a)}else{Err(E::ConflictingState)});
        assert_eq!(route::resolve(R::Exact(a),Some(S::Thumb)),if a==A::Thumb{Ok(a)}else{Err(E::ConflictingState)});
    }
}
#[test]fn all_five_decode_routes_match_direct_calls(){
    let pc=0x1000;
    let b=[0x90,0x90,0x0f];
    assert_eq!(route::decode(A::X86,pc,&b),Ok(Page::X86(x86::decode(x86::Mode::X86,pc,&b).unwrap())));
    assert_eq!(route::decode(A::X64,pc,&b),Ok(Page::X64(x86::decode(x86::Mode::X64,pc,&b).unwrap())));
    let b=[0,0xf0,0x20,0xe3];
    assert_eq!(route::decode(A::A32,pc,&b),Ok(Page::A32(a32::decode(pc as u32,&b).unwrap())));
    let b=[0,0xbf,0,0xbf];
    assert_eq!(route::decode(A::Thumb,pc,&b),Ok(Page::Thumb(thumb::decode(pc as u32,&b).unwrap())));
    let b=[0x1f,0x20,0x03,0xd5];
    assert_eq!(route::decode(A::A64,pc,&b),Ok(Page::A64(a64::decode(pc,&b).unwrap())));
}
#[test]fn partial_x86_is_preserved(){
    let p=route::decode(A::X64,0,&[0x90,0x0f]).unwrap();
    let Page::X64(p)=p else{panic!("wrong route")};
    assert_eq!(p.consumed,1);assert_eq!(p.stop,x86::Stop::Truncated{offset:1});
}
#[test]fn unknown_arm_is_preserved(){
    let Page::A64(p)=route::decode(A::A64,0,&[0xff;4]).unwrap() else{panic!("wrong route")};
    assert_eq!(p[0].op,a64::Op::Unknown);
    let Page::A32(p)=route::decode(A::A32,0,&[0xff;4]).unwrap() else{panic!("wrong route")};
    assert_eq!(p[0].op,a32::Op::Unknown);
}
#[test]fn native_decode_errors_are_preserved(){
    assert_eq!(route::decode(A::A32,1,&[0;4]),a32::decode(1,&[0;4]).map(Page::A32).map_err(D::A32));
    assert_eq!(route::decode(A::A64,1,&[0;4]),a64::decode(1,&[0;4]).map(Page::A64).map_err(D::A64));
    assert_eq!(route::decode(A::Thumb,0,&[0,0xf0]),Err(D::Thumb(thumb::Error::Truncated{offset:0})));
    assert_eq!(route::decode(A::X64,0,&[]),Err(D::X86(x86::Error::Length)));
}
#[test]fn no_narrowing_or_implicit_thumb_address_tag(){
    let pc=u64::from(u32::MAX)+1;
    assert_eq!(route::decode(A::A32,pc,&[0;4]),Err(D::AddressWidth));
    assert_eq!(route::decode(A::Thumb,pc,&[0,0xbf]),Err(D::AddressWidth));
    assert_eq!(route::decode(A::X86,pc,&[0x90]),Err(D::X86(x86::Error::AddressOverflow)));
    assert_eq!(route::decode(A::Thumb,1,&[0,0xbf]),Err(D::Thumb(thumb::Error::Alignment)));
}
