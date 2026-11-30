use negrodroid_core::{reaching_definitions as d,register_alias::Storage as S,instruction_route::Architecture as A};
use d::Origin as O;
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|n|n.to_le_bytes()).collect()}
#[test]fn diamond_merges_both_predecessors(){
    let raw=[0x75,7,0xb8,1,0,0,0,0xeb,5,0xb8,2,0,0,0,0x89,0xc1,0xc3];
    let a=d::analyze(A::X64,0,&raw).unwrap();
    let links=a.incoming(4);
    assert_eq!(links.iter().map(|l|l.fact.origin).collect::<Vec<_>>(),vec![O::Instruction(1),O::Instruction(3)]);
    assert!(links.iter().all(|l|l.fact.storage==S::X86(0)&&l.fact.mask==0xffffffff));
    assert_eq!(a.roots,vec![0]);
}
#[test]fn loop_reaches_fixed_point_and_preserves_loop_carried_definitions(){
    let raw=[0xb8,1,0,0,0,0x83,0xc0,1,0x75,0xfb,0x89,0xc2,0xc3];
    let a=d::analyze(A::X64,0,&raw).unwrap();
    assert_eq!(a.incoming(1).iter().map(|l|l.fact.origin).collect::<Vec<_>>(),vec![O::Instruction(0),O::Instruction(1)]);
    assert_eq!(a.incoming(3)[0].fact.origin,O::Instruction(1));
    assert_eq!(a,d::analyze(A::X64,0,&raw).unwrap());
}
#[test]fn calls_do_not_propagate_caller_state_to_callee_or_return(){
    let raw=[0xb8,1,0,0,0,0xe8,3,0,0,0,0x89,0xc1,0xc3,0x89,0xc2,0xc3];
    let a=d::analyze(A::X64,0,&raw).unwrap();
    assert_eq!(a.incoming(2)[0].fact.origin,O::CallReturn(1));
    assert_eq!(a.incoming(4)[0].fact.origin,O::Entry(2));
    assert_eq!(a.roots,vec![0,2]);
}
#[test]fn conditional_call_retains_not_taken_path(){
    let raw=words(&[0xe3a00001,0x1b000001,0xe1a01000,0xe12fff1e,0xe1a02000]);
    let a=d::analyze(A::A32,0,&raw).unwrap();
    let origins=a.incoming(2).iter().map(|l|l.fact.origin).collect::<Vec<_>>();
    assert_eq!(origins,vec![O::Instruction(0),O::CallReturn(1)]);
}
#[test]fn partial_masks_and_opaque_barriers_cross_blocks(){
    let raw=[0x48,0x89,0xd8,0xeb,0,0x88,0xcc,0xeb,0,0x48,0x89,0xc2];
    let a=d::analyze(A::X64,0,&raw).unwrap();
    assert_eq!(a.incoming(4).iter().map(|l|(l.fact.origin,l.fact.mask)).collect::<Vec<_>>(),vec![(O::Instruction(0),!0xff00u64),(O::Instruction(2),0xff00)]);
    let a=d::analyze(A::A64,0,&words(&[0xd2800020,0x1e222820,0x14000001,0xaa0003e1])).unwrap();
    assert_eq!(a.incoming(3)[0].fact.origin,O::Opaque(1));
}
#[test]fn closed_unseeded_cycle_and_empty_prefix(){
    let a=d::analyze(A::X64,0,&[0xc3,0xeb,0xfe]).unwrap();
    assert_eq!(a.reachable,vec![true,false]);assert_eq!(a.roots,vec![0]);
    let a=d::analyze(A::X64,0,&[0x0f]).unwrap();assert!(a.inputs.is_empty()&&a.links.is_empty());
}
#[test]fn dense_dependencies_fail_closed(){
    let mut raw=Vec::new();for _ in 0..1000{raw.extend([1,0x30]);}
    assert_eq!(d::analyze(A::Thumb,0,&raw),Err(d::Error::Budget));
}
