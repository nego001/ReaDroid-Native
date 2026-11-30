use negrodroid_core::{function_boundary as f,control_flow_graph as g,instruction_route::Architecture as A};
#[test]fn explicit_entry_splits_sequential_block(){
    let a=f::analyze(A::X64,0,&[0x90,0x90,0xc3],&[0,1]).unwrap();
    assert_eq!(a.functions.len(),2);
    assert_eq!(a.functions[0].blocks,vec![0]);
    assert_eq!(a.functions[0].boundaries[0].frontier,f::Frontier::OtherEntry(1));
    assert_eq!(a.functions[1].bytes,2);
    assert_eq!(a.functions[1].boundaries[0].frontier,f::Frontier::Exit(g::Destination::Return));
}
#[test]fn calls_do_not_merge_callee_into_caller(){
    let a=f::analyze(A::X64,0,&[0xe8,1,0,0,0,0xc3,0xc3],&[0]).unwrap();
    assert_eq!(a.functions.len(),2);
    assert_eq!(a.functions[0].blocks,vec![0,1]);assert_eq!(a.functions[0].bytes,6);
    assert!(a.functions[0].possible_call_continuation);
    assert_eq!(a.functions[1].blocks,vec![2]);assert!(!a.functions[1].possible_call_continuation);
    assert_eq!(a.owners,vec![vec![0],vec![0],vec![1]]);
}
#[test]fn shared_noncontiguous_tail_is_not_forced_into_one_function(){
    let a=f::analyze(A::X64,0,&[0xeb,4,0xeb,2,0xc3,0x90,0xc3],&[0,2]).unwrap();
    let tail=a.graph.analysis.block_at(6).unwrap();
    assert_eq!(a.owners[tail],vec![0,1]);
    assert_eq!(a.functions[0].blocks,vec![0,tail]);assert_eq!(a.functions[1].blocks,vec![1,tail]);
    assert_eq!(a.functions[0].bytes,3);assert_eq!(a.functions[1].bytes,3);
    assert_eq!(a.memberships,4);
    assert!(a.owners[a.graph.analysis.block_at(4).unwrap()].is_empty());
}
#[test]fn loops_terminate_and_partial_frontier_stays_explicit(){
    let a=f::analyze(A::X64,0,&[0x75,0xfe,0x90,0x0f],&[0]).unwrap();
    assert_eq!(a.functions[0].blocks.len(),2);assert_eq!(a.memberships,2);
    assert_eq!(a.functions[0].boundaries[0].frontier,f::Frontier::Exit(g::Destination::Undecoded(3)));
    let a=f::analyze(A::X64,0,&[0xeb,0xfe],&[0]).unwrap();
    assert_eq!(a.memberships,1);assert!(a.functions[0].boundaries.is_empty());
}
#[test]fn unknown_and_other_entry_are_frontiers(){
    let bytes:Vec<u8>=[0x14000001u32,0xffffffff,0xd65f03c0].iter().flat_map(|v|v.to_le_bytes()).collect();
    let a=f::analyze(A::A64,0,&bytes,&[0,8]).unwrap();
    assert_eq!(a.functions[0].blocks,vec![0]);
    assert_eq!(a.functions[0].boundaries[0].frontier,f::Frontier::UnknownBlock(1));
    assert!(a.owners[1].is_empty());
    let a=f::analyze(A::X64,0,&[0xeb,0,0xc3],&[0,2]).unwrap();
    assert_eq!(a.functions[0].boundaries[0].frontier,f::Frontier::OtherEntry(1));
}
#[test]fn membership_budget_fails_closed(){
    let mut raw=Vec::new();let mut seeds=Vec::new();
    for i in 0..128i32{seeds.push((i*5) as u64);raw.push(0xe9);raw.extend_from_slice(&(640-(i+1)*5).to_le_bytes());}
    for _ in 0..600{raw.extend([0x75,0]);}raw.push(0xc3);
    assert_eq!(f::analyze(A::X64,0,&raw,&seeds),Err(f::Error::MembershipBudget));
    let a=f::analyze(A::X64,0,&[0x90],&[]).unwrap();
    assert!(a.functions.is_empty());assert_eq!(a.memberships,0);
}
