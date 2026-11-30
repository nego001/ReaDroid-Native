use negrodroid_core::{function_call_graph as c,function_entry as e,control_transfer as f,instruction_route::Architecture as A};
#[test]fn ordinary_call_preserves_continuation_and_identity(){
    let a=c::analyze(A::X64,0,&[0xe8,1,0,0,0,0xc3,0xc3],&[0]).unwrap();
    assert_eq!(a.sites.len(),1);assert_eq!(a.sites[0].row,0);assert_eq!(a.sites[0].owners,vec![0]);assert_eq!(a.sites[0].destination,c::Destination::Candidate(1));
    assert_eq!(a.links,vec![c::Link{from:0,to:1,site:0}]);assert_eq!(a.outgoing(0),&a.links[..]);assert!(a.outgoing(1).is_empty());
    assert_eq!(a.component_of,vec![0,1]);assert!(a.components.iter().all(|v|!v.cyclic));
}
#[test]fn direct_and_mutual_recursion_are_candidate_cycles(){
    let a=c::analyze(A::X64,0,&[0xe8,0xfb,0xff,0xff,0xff,0xc3],&[0]).unwrap();
    assert_eq!(a.links,vec![c::Link{from:0,to:0,site:0}]);assert_eq!(a.components.len(),1);assert!(a.components[0].cyclic);
    let a=c::analyze(A::X64,0,&[0xe8,1,0,0,0,0xc3,0xe8,0xf5,0xff,0xff,0xff,0xc3],&[0]).unwrap();
    assert_eq!(a.links,vec![c::Link{from:0,to:1,site:0},c::Link{from:1,to:0,site:1}]);
    assert_eq!(a.components.len(),1);assert_eq!(a.components[0].functions,vec![0,1]);assert!(a.components[0].cyclic);
}
#[test]fn shared_call_site_has_multiple_possible_owners(){
    let raw=[0xeb,4,0xeb,2,0xc3,0x90,0xe8,1,0,0,0,0xc3,0xc3];
    let a=c::analyze(A::X64,0,&raw,&[0,2]).unwrap();
    assert_eq!(a.sites.len(),1);assert_eq!(a.sites[0].owners,vec![0,1]);
    assert_eq!(a.sites[0].destination,c::Destination::Candidate(2));
    assert_eq!(a.links,vec![c::Link{from:0,to:2,site:0},c::Link{from:1,to:2,site:0}]);
    assert!(a.components.iter().all(|v|!v.cyclic));
}
#[test]fn unowned_call_site_does_not_invent_caller(){
    let a=c::analyze(A::X64,0,&[0xe8,0,0,0,0,0xc3],&[]).unwrap();
    assert_eq!(a.sites.len(),1);assert!(a.sites[0].owners.is_empty());
    assert_eq!(a.sites[0].destination,c::Destination::Candidate(0));assert!(a.links.is_empty());
    assert_eq!(a.components[0].functions,vec![0]);assert!(!a.components[0].cyclic);
}
#[test]fn rejected_destinations_are_preserved_not_linked(){
    let raw=[0xe8,0x20,0,0,0,0xc3];
    let a=c::analyze(A::X64,0,&raw,&[0]).unwrap();
    assert_eq!(a.sites[0].destination,c::Destination::Rejected{target:f::Target::Address(37),reason:e::Rejection::OutsideWindow});
    assert_eq!(a.sites[0].owners,vec![0]);assert!(a.links.is_empty());
    let a=c::analyze(A::X64,0,&[0xe8,0,0,0,0,0x0f],&[0]).unwrap();
    assert_eq!(a.sites[0].destination,c::Destination::Rejected{target:f::Target::Address(5),reason:e::Rejection::UndecodedTail});
    let a=c::analyze(A::X64,0,&[0xe8,0xfc,0xff,0xff,0xff,0xc3],&[0]).unwrap();
    assert_eq!(a.sites[0].destination,c::Destination::Rejected{target:f::Target::Address(1),reason:e::Rejection::InteriorInstruction});
    let raw=0xd63f0000u32.to_le_bytes();let a=c::analyze(A::A64,0,&raw,&[0]).unwrap();
    assert_eq!(a.sites[0].destination,c::Destination::Rejected{target:f::Target::Indirect,reason:e::Rejection::Indirect});assert!(a.links.is_empty());
}
#[test]fn deep_chain_is_iterative_and_stable(){
    let mut raw=Vec::new();
    for _ in 0..600{raw.extend([0xe8,1,0,0,0,0xc3]);}
    raw.push(0xc3);
    let a=c::analyze(A::X64,0,&raw,&[0]).unwrap();
    assert_eq!(a.links.len(),600);assert_eq!(a.components.len(),601);assert_eq!(a.component_of,(0..601).collect::<Vec<_>>());
    assert!(a.components.iter().all(|v|!v.cyclic));
    assert_eq!(a.links[599],c::Link{from:599,to:600,site:599});
}
#[test]fn empty_and_conditional_calls(){
    let a=c::analyze(A::X64,0,&[0x90],&[]).unwrap();assert!(a.sites.is_empty()&&a.components.is_empty());
    let raw:Vec<u8>=[0x1b000000u32,0xe1a00000,0xe1a00000].iter().flat_map(|v|v.to_le_bytes()).collect();
    let a=c::analyze(A::A32,0,&raw,&[0]).unwrap();
    assert_eq!(a.sites[0].predicate,f::Predicate::Condition(1));assert_eq!(a.sites[0].destination,c::Destination::Candidate(1));
}
