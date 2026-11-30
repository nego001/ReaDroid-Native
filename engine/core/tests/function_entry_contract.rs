use negrodroid_core::{function_entry as e,control_transfer as f,instruction_route::Architecture as A};
use e::{Evidence as E,Rejection as R};
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|v|v.to_le_bytes()).collect()}
#[test]fn merge_seed_and_call_evidence_in_address_order(){
    let raw=[0xe8,5,0,0,0,0xe8,0,0,0,0,0xc3];
    let a=e::analyze(A::X64,0x1000,&raw,&[0x100a,0x1000,0x100a]).unwrap();
    assert_eq!(a.candidates.len(),2);assert!(a.rejected.is_empty());
    assert_eq!(a.candidates[0].address,0x1000);
    let c=a.candidate_at(0x100a).unwrap();
    assert_eq!((c.row,c.offset),(2,10));
    assert_eq!(c.evidence,vec![E::ExplicitSeed{index:0},E::ExplicitSeed{index:2},
        E::CallSite{row:0,predicate:f::Predicate::Unconditional},E::CallSite{row:1,predicate:f::Predicate::Unconditional}]);
    assert!(a.candidate_at(0x1001).is_none());
}
#[test]fn no_implicit_entry_or_jump_heuristic(){
    let a=e::analyze(A::X64,0,&[0xeb,0,0xc3],&[]).unwrap();
    assert!(a.candidates.is_empty()&&a.rejected.is_empty());
    let a=e::analyze(A::X64,0,&[0x90,0xc3],&[]).unwrap();assert!(a.candidates.is_empty());
}
#[test]fn reject_interior_tail_outside_and_overflow(){
    let a=e::analyze(A::X64,0x1000,&[0xe8,0xfc,0xff,0xff,0xff,0x0f],&[0x1005,0x1006,0xfff]).unwrap();
    assert!(a.candidates.is_empty());
    assert_eq!(a.rejected.iter().map(|r|r.reason).collect::<Vec<_>>(),vec![R::UndecodedTail,R::OutsideWindow,R::OutsideWindow,R::InteriorInstruction]);
    let a=e::analyze(A::X64,0,&[0xe8,0xfa,0xff,0xff,0xff],&[]).unwrap();
    assert_eq!(a.rejected[0].reason,R::Overflow);
}
#[test]fn reject_unknown_and_indirect_arm_targets(){
    let a=e::analyze(A::A64,0x1000,&words(&[0x94000001,0xffffffff,0xd63f0000]),&[0x1004]).unwrap();
    assert!(a.candidates.is_empty());
    assert_eq!(a.rejected.iter().map(|r|r.reason).collect::<Vec<_>>(),vec![R::UnknownInstruction,R::UnknownInstruction,R::Indirect]);
}
#[test]fn architecture_modes_and_predicates(){
    let a=e::analyze(A::A32,0x1000,&words(&[0x1b000000,0xe1a00000,0xe1a00000]),&[]).unwrap();
    assert_eq!(a.candidates[0].address,0x1008);
    assert_eq!(a.candidates[0].evidence,vec![E::CallSite{row:0,predicate:f::Predicate::Condition(1)}]);
    let a=e::analyze(A::Thumb,0x1000,&[0,0xbf],&[0x1000]).unwrap();assert_eq!(a.candidates.len(),1);
    let a=e::analyze(A::X86,0,&[0xe8,0,0,0,0,0xc3],&[]).unwrap();assert_eq!(a.candidates[0].address,5);
    let a=e::analyze(A::A64,0,&words(&[0x94000001,0xd65f03c0]),&[]).unwrap();assert_eq!(a.candidates[0].address,4);
}
#[test]fn bounded_seed_and_call_evidence(){
    assert_eq!(e::analyze(A::X64,0,&[0x90],&[0;129]),Err(e::Error::SeedLimit));
    let a=e::analyze(A::X64,0,&[0x90],&[0;128]).unwrap();assert_eq!(a.candidates[0].evidence.len(),128);
    let mut raw=Vec::new();for i in 0..700i32{raw.push(0xe8);raw.extend_from_slice(&(3500-(i+1)*5).to_le_bytes());}raw.push(0xc3);
    let a=e::analyze(A::X64,0,&raw,&[]).unwrap();assert_eq!(a.candidates.len(),1);assert_eq!(a.candidates[0].evidence.len(),700);
    let pc=u64::MAX-255;
    let a=e::analyze(A::X64,pc,&[0x90],&[pc]).unwrap();assert_eq!(a.candidates[0].address,pc);
    assert!(e::analyze(A::X64,0,&[],&[]).is_err());
}
