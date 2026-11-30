use negrodroid_core::{register_access as m,control_transfer as f,instruction_route::Architecture as A};
use m::{Register as R,Coverage as C};
fn x(i:u8,bits:u8)->R{R::X86{index:i,bits,high_byte:false}}
fn z(i:u8,bits:u8)->R{R::Arm64{index:i,bits,stack:i==31}}
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|n|n.to_le_bytes()).collect()}
#[test]fn x64_move_arithmetic_and_compare(){
    let a=m::analyze(A::X64,0,&[0x48,0x89,0xd8,0x48,0x01,0xc8,0x48,0x39,0xd0]).unwrap();
    assert_eq!(a.rows.len(),3);
    assert_eq!(a.rows[0].reads,vec![x(3,64)]);assert_eq!(a.rows[0].writes,vec![x(0,64)]);
    assert_eq!(a.rows[1].reads,vec![x(1,64),x(0,64)]);assert_eq!(a.rows[1].writes,vec![x(0,64)]);
    assert_eq!(a.rows[2].reads,vec![x(2,64),x(0,64)]);assert!(a.rows[2].writes.is_empty());
}
#[test]fn memory_address_reads_are_not_destination_writes(){
    let a=m::analyze(A::X64,0,&[0x48,0x89,0x04,0x8b,0x48,0x8b,0x04,0x8b]).unwrap();
    assert_eq!(a.rows[0].reads,vec![x(0,64),x(3,64),x(1,64)]);assert!(a.rows[0].writes.is_empty());
    assert_eq!(a.rows[1].reads,vec![x(3,64),x(1,64)]);assert_eq!(a.rows[1].writes,vec![x(0,64)]);
}
#[test]fn high_byte_and_implicit_stack(){
    let a=m::analyze(A::X64,0,&[0x88,0xc4,0x50,0x59,0xe8,0,0,0,0,0xc3]).unwrap();
    assert_eq!(a.rows[0].writes,vec![R::X86{index:0,bits:8,high_byte:true}]);
    assert_eq!(a.rows[1].reads,vec![x(4,64),x(0,64)]);assert_eq!(a.rows[1].writes,vec![x(4,64)]);
    assert_eq!(a.rows[2].writes,vec![x(4,64),x(1,64)]);
    for row in &a.rows[3..]{assert_eq!(row.reads,vec![x(4,64)]);assert_eq!(row.writes,vec![x(4,64)]);}
    let a=m::analyze(A::X86,0,&[0x40,0xc3]).unwrap();
    assert_eq!(a.rows[0].writes,vec![x(0,32)]);assert_eq!(a.rows[1].reads,vec![x(4,32)]);
}
#[test]fn a64_zero_sp_and_partial_writes(){
    let a=m::analyze(A::A64,0,&words(&[0x910043e0,0x9100401f,0xd2800021,0xf2800041,0x8b1f0002,0x94000001,0xd65f03c0])).unwrap();
    assert_eq!(a.rows[0].reads,vec![z(31,64)]);assert_eq!(a.rows[0].writes,vec![z(0,64)]);
    assert_eq!(a.rows[1].writes,vec![z(31,64)]);
    assert!(a.rows[2].reads.is_empty());assert_eq!(a.rows[2].writes,vec![z(1,64)]);
    assert_eq!(a.rows[3].reads,vec![z(1,64)]);assert_eq!(a.rows[3].writes,vec![z(1,64)]);
    assert_eq!(a.rows[4].reads,vec![z(0,64)]);assert_eq!(a.rows[4].writes,vec![z(2,64)]);
    assert_eq!(a.rows[5].writes,vec![z(30,64)]);assert_eq!(a.rows[6].reads,vec![z(30,64)]);
}
#[test]fn arm32_and_thumb_preserve_conditional_context(){
    let a=m::analyze(A::A32,0,&words(&[0x12810001,0xe5801000,0xeb000000])).unwrap();
    assert_eq!(a.rows[0].predicate,f::Predicate::Condition(1));assert_eq!(a.rows[0].reads,vec![R::Arm32(1)]);assert_eq!(a.rows[0].writes,vec![R::Arm32(0)]);
    assert_eq!(a.rows[1].reads,vec![R::Arm32(0),R::Arm32(1)]);assert!(a.rows[1].writes.is_empty());assert_eq!(a.rows[2].writes,vec![R::Arm32(14)]);
    let a=m::analyze(A::Thumb,0,&[1,0x20,1,0x30,1,0xb4,1,0xbc]).unwrap();
    assert!(a.rows.iter().all(|r|r.predicate==f::Predicate::ThumbContextUnverified));
    assert!(a.rows[0].reads.is_empty());assert_eq!(a.rows[1].reads,vec![R::Arm32(0)]);
    assert_eq!(a.rows[2].reads,vec![R::Arm32(13),R::Arm32(0)]);assert_eq!(a.rows[3].writes,vec![R::Arm32(13),R::Arm32(0)]);
}
#[test]fn unknown_not_projected_and_partial_are_distinct(){
    let a=m::analyze(A::A64,0,&words(&[0xd503201f,0xffffffff,0x1e222820])).unwrap();
    assert_eq!(a.rows.iter().map(|r|r.coverage).collect::<Vec<_>>(),vec![C::KnownGpr,C::Unknown,C::NotProjected]);
    assert!(a.rows.iter().all(|r|r.reads.is_empty()&&r.writes.is_empty()));
    let a=m::analyze(A::X64,0,&[0x90,0x0f]).unwrap();assert_eq!(a.stop,f::Stop::Truncated);assert_eq!(a.consumed,1);
    assert!(m::analyze(A::X64,0,&[],).is_err());
}
