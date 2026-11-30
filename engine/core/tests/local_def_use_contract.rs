use negrodroid_core::{local_def_use as d,register_alias::Storage as S,instruction_route::Architecture as A};
use d::Origin as O;
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|n|n.to_le_bytes()).collect()}
#[test]fn partial_writes_preserve_other_bit_origins(){
    // mov rax,rbx; mov ah,cl; mov rdx,rax
    let a=d::analyze(A::X64,0,&[0x48,0x89,0xd8,0x88,0xcc,0x48,0x89,0xc2]).unwrap();
    let links=a.incoming(2);
    assert_eq!(links.len(),2);
    assert_eq!((links[0].storage,links[0].origin,links[0].mask),(S::X86(0),O::Instruction(0),!0xff00u64));
    assert_eq!((links[1].origin,links[1].mask),(O::Instruction(1),0xff00));
    assert_eq!(a.incoming(0)[0].origin,O::BlockInput(0));
}
#[test]fn zero_extension_kills_old_upper_half(){
    let a=d::analyze(A::X64,0,&[0x48,0x89,0xd8,0x89,0xc8,0x48,0x89,0xc2]).unwrap();
    let links=a.incoming(2);assert_eq!(links.len(),1);
    assert_eq!((links[0].origin,links[0].mask,links[0].zeroed),(O::Instruction(1),u64::MAX,0xffffffff00000000));
}
#[test]fn reads_use_pre_instruction_state(){
    let a=d::analyze(A::X64,0,&[0x48,0x89,0xd8,0x48,0x01,0xc0,0x48,0x89,0xc2]).unwrap();
    assert_eq!(a.incoming(1).len(),1);
    assert_eq!(a.incoming(1)[0].origin,O::Instruction(0));
    assert_eq!(a.incoming(2)[0].origin,O::Instruction(1));
}
#[test]fn predicated_definitions_keep_alternatives(){
    // MOV r0,#1; MOVNE r0,#2; MOV r1,r0
    let a=d::analyze(A::A32,0,&words(&[0xe3a00001,0x13a00002,0xe1a01000])).unwrap();
    assert_eq!(a.incoming(2).iter().map(|l|l.origin).collect::<Vec<_>>(),vec![O::Instruction(0),O::Instruction(1)]);
    assert!(a.incoming(2).iter().all(|l|l.mask==0xffffffff));
    let a=d::analyze(A::Thumb,0,&[1,0x20,1,0x30]).unwrap();
    assert_eq!(a.incoming(1).iter().map(|l|l.origin).collect::<Vec<_>>(),vec![O::BlockInput(0),O::Instruction(0)]);
}
#[test]fn nonprojected_effect_resets_provenance(){
    // mov rax,rbx; cpuid (if unsupported, use known vector instruction); mov rdx,rax.
    let a=d::analyze(A::A64,0,&words(&[0xd2800020,0x1e222820,0xaa0003e1])).unwrap();
    assert_eq!(a.incoming(2).len(),1);assert_eq!(a.incoming(2)[0].origin,O::Opaque(1));
    let a=d::analyze(A::X64,0,&[0x48,0x89,0xd8,0xeb,0,0x48,0x89,0xc2]).unwrap();
    assert_eq!(a.incoming(2)[0].origin,O::BlockInput(1));
}
#[test]fn dense_conditional_dependencies_fail_closed(){
    let mut raw=Vec::new();for _ in 0..1000{raw.extend([1,0x30]);}
    assert_eq!(d::analyze(A::Thumb,0,&raw),Err(d::Error::Budget));
    let a=d::analyze(A::X64,0,&[0x0f]).unwrap();assert!(a.blocks.is_empty()&&a.links.is_empty());
}
