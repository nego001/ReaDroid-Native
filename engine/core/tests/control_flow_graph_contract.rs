use negrodroid_core::{control_flow_graph as g,control_transfer as f,instruction_route::Architecture as A};
use g::{Destination as D,Kind as K};
use f::Predicate as P;
fn edges(graph:&g::Graph,i:usize)->Vec<(K,D,P)>{
    graph.outgoing(i).iter().map(|e|(e.kind,e.destination,e.predicate)).collect()
}
#[test]fn conditional_loop_and_fallthrough(){
    let x=g::analyze(A::X64,0x1000,&[0x90,0x90,0x75,0xfd,0x90,0xc3]).unwrap();
    assert_eq!(x.analysis.blocks.len(),3);
    assert_eq!(edges(&x,0),vec![(K::Sequential,D::Block(1),P::Unconditional)]);
    assert_eq!(edges(&x,1),vec![(K::Jump,D::Block(1),P::Condition(5)),(K::PredicateFalse,D::Block(2),P::Condition(5))]);
    assert_eq!(edges(&x,2),vec![(K::Return,D::Return,P::Unconditional)]);
    assert!(x.outgoing(3).is_empty());
}
#[test]fn call_interior_target_and_possible_return(){
    let x=g::analyze(A::X86,0x1000,&[0xe8,0xfc,0xff,0xff,0xff,0xeb,0,0x90]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Call,D::InteriorInstruction(0x1001),P::Unconditional),(K::PossibleReturn,D::Block(1),P::Unconditional)]);
    assert_eq!(edges(&x,1),vec![(K::Jump,D::Block(2),P::Unconditional)]);
    assert_eq!(edges(&x,2),vec![(K::Sequential,D::EndOfWindow,P::Unconditional)]);
}
#[test]fn distinguish_outside_undecoded_and_overflow(){
    let x=g::analyze(A::X64,0x1000,&[0xeb,0,0x0f]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Jump,D::Undecoded(0x1002),P::Unconditional)]);
    let x=g::analyze(A::X64,0x1000,&[0xeb,0x7f]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Jump,D::OutsideWindow(0x1081),P::Unconditional)]);
    let x=g::analyze(A::X64,0,&[0xeb,0xfc]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Jump,D::Overflow,P::Unconditional)]);
}
#[test]fn unknown_is_barrier_and_indirect_stays_unresolved(){
    let raw:Vec<u8>=[0xffffffff_u32,0xd63f0000,0xd61f0000,0xd65f03c0].iter().flat_map(|w|w.to_le_bytes()).collect();
    let x=g::analyze(A::A64,0x2000,&raw).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Unknown,D::Unknown,P::Unconditional)]);
    assert_eq!(edges(&x,1),vec![(K::Call,D::Indirect,P::Unconditional),(K::PossibleReturn,D::Block(2),P::Unconditional)]);
    assert_eq!(edges(&x,2),vec![(K::Jump,D::Indirect,P::Unconditional)]);
    assert_eq!(edges(&x,3),vec![(K::Return,D::Return,P::Unconditional)]);
}
#[test]fn thumb_unverified_predicate_preserved(){
    let x=g::analyze(A::Thumb,0x1000,&[0x70,0x47,0x00,0xbf]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Jump,D::Indirect,P::ThumbContextUnverified),(K::PredicateFalse,D::Block(1),P::ThumbContextUnverified)]);
    assert_eq!(edges(&x,1),vec![(K::Sequential,D::EndOfWindow,P::ThumbContextUnverified)]);
}
#[test]fn predicated_arm_call_separates_return_and_not_taken(){
    let raw:Vec<u8>=[0x1b000000_u32,0xe1a00000,0xe1a00000].iter().flat_map(|w|w.to_le_bytes()).collect();
    let x=g::analyze(A::A32,0x1000,&raw).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Call,D::Block(2),P::Condition(1)),(K::PossibleReturn,D::Block(1),P::Condition(1)),(K::PredicateFalse,D::Block(1),P::Condition(1))]);
}
#[test]fn partial_sequential_tail_and_empty_graph(){
    let x=g::analyze(A::X64,0,&[0x90,0x0f]).unwrap();
    assert_eq!(edges(&x,0),vec![(K::Sequential,D::Undecoded(1),P::Unconditional)]);
    let x=g::analyze(A::X64,0,&[0x0f]).unwrap();
    assert!(x.edges.is_empty()&&x.analysis.blocks.is_empty());
}
#[test]fn bounded_maximum_and_traps(){
    let x=g::analyze(A::X64,0,&vec![0xcc;4096]).unwrap();
    assert_eq!(x.edges.len(),4096);
    for i in 0..4096{assert_eq!(edges(&x,i),vec![(K::Trap,D::Trap,P::Unconditional)]);}
    assert!(g::analyze(A::X64,0,&vec![0;4097]).is_err());
}
