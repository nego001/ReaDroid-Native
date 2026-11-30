use negrodroid_core::{cross_reference as x,control_transfer as f,instruction_route::Architecture as A,x86_decode::Segment};
use x::{Kind as K,Target as T,Location as L};
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|v|v.to_le_bytes()).collect()}
#[test]fn direct_control_references_are_not_duplicated(){
    let a=x::analyze(A::X64,0x1000,&[0x90,0x90,0x75,0xfd,0xe8,0xf7,0xff,0xff,0xff,0xc3]).unwrap();
    assert_eq!(a.references.len(),2);
    let r=a.references[0];assert_eq!((r.source_row,r.source_address,r.source_offset,r.source_length,r.operand),(2,0x1002,2,2,None));
    assert_eq!((r.kind,r.target,r.location,r.predicate),(K::Jump,T::Address(0x1001),L::DecodedBoundary,f::Predicate::Condition(5)));
    let r=a.references[1];assert_eq!((r.kind,r.target,r.location),(K::Call,T::Address(0x1000),L::DecodedBoundary));
}
#[test]fn unresolved_and_partial_coordinates_remain_distinct(){
    for (raw,pc,target,location) in [
        (vec![0xeb,0xff],0x1000,T::Address(0x1001),L::DecodedInterior),
        (vec![0xeb,0,0x0f],0x1000,T::Address(0x1002),L::UndecodedTail),
        (vec![0xeb,0x7f],0x1000,T::Address(0x1081),L::OutsideWindow),
        (vec![0xeb,0xfc],0,T::Overflow,L::Unresolved)
    ]{let a=x::analyze(A::X64,pc,&raw).unwrap();assert_eq!(a.references.len(),1);assert_eq!((a.references[0].target,a.references[0].location),(target,location));}
    let a=x::analyze(A::A64,0,&words(&[0xd61f0000,0xd63f0000,0xd65f03c0])).unwrap();
    assert_eq!(a.references.iter().map(|r|(r.kind,r.target,r.location)).collect::<Vec<_>>(),vec![(K::Jump,T::Indirect,L::Unresolved),(K::Call,T::Indirect,L::Unresolved)]);
}
#[test]fn ip_relative_operand_and_segment_override(){
    for (raw,target,location) in [
        (vec![0x48,0x8b,0x05,0,0,0,0,0x90],T::Address(0x1007),L::DecodedBoundary),
        (vec![0x64,0x48,0x8b,0x05,0,0,0,0,0x90],T::SegmentRelative{offset:0x1008,segment:Segment::Fs},L::Unresolved)
    ]{
        let a=x::analyze(A::X64,0x1000,&raw).unwrap();
        assert_eq!(a.references.len(),1);let r=a.references[0];
        assert_eq!((r.kind,r.target,r.location),(K::IpRelativeOperand,target,location));assert!(r.operand.is_some());
    }
}
#[test]fn a64_address_and_literal_are_not_control_edges(){
    let a=x::analyze(A::A64,0x1000,&words(&[0x10000000,0x58000040,0xd503201f,0xd503201f])).unwrap();
    assert_eq!(a.references.iter().map(|r|(r.kind,r.target,r.location)).collect::<Vec<_>>(),vec![
        (K::AddressMaterialization,T::Address(0x1000),L::DecodedBoundary),
        (K::LiteralMemory,T::Address(0x100c),L::DecodedBoundary)]);
    assert!(a.references.iter().all(|r|r.operand.is_some()));
}
#[test]fn thumb_literal_and_arm_branch_keep_predicates(){
    let a=x::analyze(A::Thumb,0x1000,&[0,0x48,0,0xbf,0,0xbf]).unwrap();
    assert_eq!(a.references.len(),1);
    assert_eq!((a.references[0].kind,a.references[0].target,a.references[0].predicate),(K::LiteralMemory,T::Address(0x1004),f::Predicate::ThumbContextUnverified));
    let a=x::analyze(A::A32,0x1000,&words(&[0x1a000000,0xe1a00000,0xe1a00000])).unwrap();
    assert_eq!(a.references.len(),1);assert_eq!(a.references[0].predicate,f::Predicate::Condition(1));
    assert_eq!(a.references[0].target,T::Address(0x1008));
}
#[test]fn no_immediate_heuristics_and_explicit_coverage(){
    let a=x::analyze(A::X86,0x1000,&[0xb8,0,0x10,0,0,0x90]).unwrap();
    assert!(a.references.is_empty());assert_eq!(a.unknown_rows,0);
    let a=x::analyze(A::A64,0,&words(&[0xffffffff,0xd503201f])).unwrap();assert_eq!(a.unknown_rows,1);assert!(a.references.is_empty());
    let a=x::analyze(A::X64,0,&[0x0f]).unwrap();assert_eq!(a.stop,f::Stop::Truncated);assert_eq!(a.consumed,0);
    assert!(x::analyze(A::X64,0,&[]).is_err());assert!(x::analyze(A::X64,0,&vec![0;4097]).is_err());
    let a=x::analyze(A::X64,0,&vec![0x90;4096]).unwrap();assert!(a.references.is_empty());assert_eq!(a.consumed,4096);
}
