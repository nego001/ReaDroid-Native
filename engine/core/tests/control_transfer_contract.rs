use negrodroid_core::{control_transfer as f,instruction_route::Architecture as A};
use f::{Transfer as T,Target,Predicate as P,Stop};
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|x|x.to_le_bytes()).collect()}
#[test]fn x86_direct_calls_jumps_returns_and_traps(){
    let raw=[0x90,0x75,0x02,0xeb,0xfb,0xe8,0,0,0,0,0xc3,0xcc];
    for arch in [A::X86,A::X64]{
        let p=f::decode(arch,0x1000,&raw).unwrap();assert_eq!(p.stop,Stop::Complete);
        assert_eq!(p.consumed,raw.len());
        assert_eq!(p.rows.iter().map(|r|(r.transfer,r.predicate)).collect::<Vec<_>>(),vec![
            (T::Sequential,P::Unconditional),(T::Jump(Target::Address(0x1005)),P::Condition(5)),
            (T::Jump(Target::Address(0x1000)),P::Unconditional),(T::Call(Target::Address(0x100a)),P::Unconditional),
            (T::Return,P::Unconditional),(T::Trap,P::Unconditional)]);
        assert_eq!(p.rows.iter().map(|r|r.offset).collect::<Vec<_>>(),vec![0,1,3,5,10,11]);
    }
}
#[test]fn x86_partial_has_no_invented_rows(){
    let p=f::decode(A::X64,0x1000,&[0x90,0x0f]).unwrap();
    assert_eq!(p.stop,Stop::Truncated);assert_eq!(p.consumed,1);assert_eq!(p.rows.len(),1);
    let p=f::decode(A::X64,0,&[0xeb,0xfc]).unwrap();
    assert_eq!(p.rows[0].transfer,T::Jump(Target::Overflow));
}
#[test]fn arm64_direct_indirect_conditional_and_register_tests(){
    let p=f::decode(A::A64,0x1000,&words(&[0x14000002,0x94000001,0x54000040,0xb4000040,0x36000040,0xd61f0000,0xd63f0000,0xd65f03c0,0xffffffff])).unwrap();
    assert_eq!(p.rows[0].transfer,T::Jump(Target::Address(0x1008)));
    assert_eq!(p.rows[1].transfer,T::Call(Target::Address(0x1008)));
    assert_eq!(p.rows[2].predicate,P::Condition(0));
    assert_eq!(p.rows[3].predicate,P::RegisterTest);assert_eq!(p.rows[4].predicate,P::RegisterTest);
    assert_eq!(p.rows[5].transfer,T::Jump(Target::Indirect));assert_eq!(p.rows[6].transfer,T::Call(Target::Indirect));
    assert_eq!(p.rows[7].transfer,T::Return);assert_eq!(p.rows[8].transfer,T::Unknown);
}
#[test]fn arm32_predicated_transfers_and_pc_writes(){
    let p=f::decode(A::A32,0x1000,&words(&[0x1a000000,0xeb000000,0xe12fff1e,0xe12fff30,0xe1a0f000,0xffffffff])).unwrap();
    assert_eq!(p.rows[0].transfer,T::Jump(Target::Address(0x1008)));
    assert_eq!(p.rows[0].predicate,P::Condition(1));
    assert_eq!(p.rows[1].transfer,T::Call(Target::Address(0x100c)));
    assert_eq!(p.rows[2].transfer,T::Jump(Target::Indirect));
    assert_eq!(p.rows[3].transfer,T::Call(Target::Indirect));
    assert!(matches!(p.rows[4].transfer,T::Jump(Target::Indirect)|T::Unknown));
    assert_eq!(p.rows[5].transfer,T::Unknown);
}
#[test]fn thumb_context_is_never_assumed(){
    let p=f::decode(A::Thumb,0x1000,&[0x08,0xbf,0x00,0xbf,0x00,0xe0,0x70,0x47,0x00,0xbd]).unwrap();
    assert!(p.rows.iter().all(|r|r.predicate==P::ThumbContextUnverified));
    assert_eq!(p.rows[0].transfer,T::Unknown);
    assert_eq!(p.rows[1].transfer,T::Sequential);
    assert_eq!(p.rows[2].transfer,T::Jump(Target::Address(0x1008)));
    assert_eq!(p.rows[3].transfer,T::Jump(Target::Indirect));
    assert_eq!(p.rows[4].transfer,T::Jump(Target::Indirect));
}
#[test]fn input_limits_and_alignment(){
    assert_eq!(f::decode(A::X64,0,&[]),Err(f::Error::Length));
    assert_eq!(f::decode(A::X64,0,&vec![0;4097]),Err(f::Error::Length));
    assert!(f::decode(A::A64,1,&[0;4]).is_err());
    let p=f::decode(A::X64,0,&vec![0x90;4096]).unwrap();
    assert_eq!(p.rows.len(),4096);assert_eq!(p.consumed,4096);
}
