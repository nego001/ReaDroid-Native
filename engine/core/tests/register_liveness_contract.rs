use negrodroid_core::{register_liveness as l,register_alias::Storage as S,instruction_route::Architecture as A};
fn mask(v:&[l::Live],s:S)->u64{v.iter().find(|x|x.storage==s).map_or(0,|x|x.mask)}
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|n|n.to_le_bytes()).collect()}
#[test]fn overwrites_kill_only_definite_bits(){
    // mov ah,cl; mov eax,ebx; ret
    let a=l::analyze(A::X64,0,&[0x88,0xcc,0x89,0xd8,0xc3]).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::X86(0)),0);
    assert_eq!(mask(&a.rows[0].before,S::X86(1)),u64::MAX);
    assert_eq!(mask(&a.rows[1].before,S::X86(0)),0);
    assert_eq!(mask(&a.rows[1].after,S::X86(0)),u64::MAX);
    let a=l::analyze(A::X64,0,&[0x88,0xcc,0xc3]).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::X86(0)),!0xff00u64);
}
#[test]fn read_modify_write_and_zero_extension(){
    let a=l::analyze(A::X64,0,&[0x83,0xc0,1,0xc3]).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::X86(0)),0xffffffff);
    assert_eq!(mask(&a.rows[0].after,S::X86(0)),u64::MAX);
    let a=l::analyze(A::A64,0,&words(&[0x52800020,0xd65f03c0])).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::Arm64(0)),0);
    assert_eq!(mask(&a.rows[0].after,S::Arm64(0)),u64::MAX);
    assert_eq!(mask(&a.rows[0].before,S::Arm64Sp),u64::MAX);
}
#[test]fn closed_cycles_reach_fixed_point(){
    let a=l::analyze(A::X64,0,&[0x89,0xc1,0xeb,0xfc]).unwrap();
    assert_eq!(a.blocks.len(),1);assert!(!a.blocks[0].external_exit);
    assert_eq!(a.blocks[0].entry,vec![l::Live{storage:S::X86(0),mask:0xffffffff}]);
    assert_eq!(a.blocks[0].entry,a.blocks[0].exit);
    assert_eq!(a,l::analyze(A::X64,0,&[0x89,0xc1,0xeb,0xfc]).unwrap());
    let a=l::analyze(A::X64,0,&[0xeb,0xfe]).unwrap();assert!(a.rows[0].before.is_empty());
}
#[test]fn conditional_writes_preserve_old_values(){
    let a=l::analyze(A::A32,0,&words(&[0x13a00001])).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::Arm32(0)),0xffffffff);
    let a=l::analyze(A::Thumb,0,&[1,0x20]).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::Arm32(0)),0xffffffff);
    let a=l::analyze(A::A32,0,&words(&[0xe3a00001])).unwrap();
    assert_eq!(mask(&a.rows[0].before,S::Arm32(0)),0);
}
#[test]fn calls_unknowns_and_partial_exits_are_conservative(){
    let a=l::analyze(A::X64,0,&[0xe8,0,0,0,0,0xeb,0xfe]).unwrap();
    assert!(a.rows[0].opaque);assert_eq!(a.rows[0].before.len(),16);assert!(a.blocks[0].external_exit);
    let a=l::analyze(A::A64,0,&words(&[0xffffffff,0x14000000])).unwrap();
    assert!(a.rows[0].opaque);assert_eq!(a.rows[0].before.len(),32);
    let a=l::analyze(A::X64,0,&[0x90,0x0f]).unwrap();
    assert!(a.blocks[0].external_exit);assert_eq!(a.rows[0].after.len(),16);
    let a=l::analyze(A::X64,0,&[0x0f]).unwrap();assert!(a.rows.is_empty());
}
#[test]fn successor_union_keeps_both_possible_reads(){
    // conditional branch to second loop; each loop reads a different GPR.
    let a=l::analyze(A::X64,0,&[0x75,4,0x89,0xc1,0xeb,0xfc,0x89,0xd3,0xeb,0xfc]).unwrap();
    assert_eq!(mask(&a.rows[0].after,S::X86(0)),0xffffffff);
    assert_eq!(mask(&a.rows[0].after,S::X86(2)),0xffffffff);
    assert_eq!(a.rows[0].after.len(),2);
}
#[test]fn large_window_is_bounded_and_domain_is_architecture_specific(){
    let raw=vec![0x90;4096];let a=l::analyze(A::X86,0,&raw).unwrap();
    assert_eq!(a.rows.len(),4096);assert_eq!(a.domain.len(),8);
    assert!(a.work<=l::MAX_WORK);
    assert!(a.rows[0].before.iter().all(|v|v.mask==0xffffffff));
}
