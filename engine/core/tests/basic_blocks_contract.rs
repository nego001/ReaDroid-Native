use negrodroid_core::{basic_blocks as b,control_transfer as f,instruction_route::Architecture as A};
use f::{Transfer as T,Target,Predicate as P,Stop};
use b::End;
#[test]fn exact_targets_split_sequential_runs(){
    // NOP, NOP, JNZ backwards to second NOP, NOP, RET.
    let a=b::analyze(A::X64,0x1000,&[0x90,0x90,0x75,0xfd,0x90,0xc3]).unwrap();
    assert_eq!(a.blocks.iter().map(|x|(x.offset,x.length,x.row_count,x.end)).collect::<Vec<_>>(),vec![
        (0,1,1,End::NextLeader),
        (1,3,2,End::Transfer(T::Jump(Target::Address(0x1001)),P::Condition(5))),
        (4,2,2,End::Transfer(T::Return,P::Unconditional))]);
    assert_eq!(a.block_at(0x1001),Some(1));assert_eq!(a.block_at(0x1002),None);
    assert_eq!(a.block_for_row(2),Some(1));assert_eq!(a.block_for_row(5),None);
}
#[test]fn calls_split_but_interior_targets_never_create_rows(){
    // CALL into its own immediate bytes; JMP to following NOP.
    let a=b::analyze(A::X86,0x1000,&[0xe8,0xfc,0xff,0xff,0xff,0xeb,0,0x90]).unwrap();
    assert_eq!(a.blocks.len(),3);assert_eq!(a.blocks[0].length,5);
    assert_eq!(a.blocks[0].end,End::Transfer(T::Call(Target::Address(0x1001)),P::Unconditional));
    assert_eq!(a.block_at(0x1001),None);assert_eq!(a.block_at(0x1007),Some(2));
    assert_eq!(a.blocks[2].end,End::DecodedBoundary(Stop::Complete));
}
#[test]fn unknown_is_isolated_without_claiming_reachability(){
    let raw:Vec<u8>=[0xd503201f_u32,0xffffffff,0xd503201f,0xd65f03c0].iter().flat_map(|w|w.to_le_bytes()).collect();
    let a=b::analyze(A::A64,0x2000,&raw).unwrap();
    assert_eq!(a.blocks.len(),3);
    assert_eq!(a.blocks[0].end,End::NextLeader);
    assert_eq!(a.blocks[1].row_count,1);
    assert_eq!(a.blocks[1].end,End::Transfer(T::Unknown,P::Unconditional));
    assert_eq!(a.blocks[2].end,End::Transfer(T::Return,P::Unconditional));
}
#[test]fn thumb_it_barrier_preserves_unverified_context(){
    let a=b::analyze(A::Thumb,0x1000,&[0x00,0xbf,0x08,0xbf,0x00,0xbf,0x70,0x47]).unwrap();
    assert_eq!(a.blocks.len(),3);
    assert_eq!(a.blocks[1].end,End::Transfer(T::Unknown,P::ThumbContextUnverified));
    assert_eq!(a.blocks[2].end,End::Transfer(T::Jump(Target::Indirect),P::ThumbContextUnverified));
}
#[test]fn partial_prefix_and_empty_decode_never_extend(){
    let a=b::analyze(A::X64,0,&[0x90,0x0f]).unwrap();
    assert_eq!(a.blocks.len(),1);assert_eq!(a.blocks[0].length,1);
    assert_eq!(a.blocks[0].end,End::DecodedBoundary(Stop::Truncated));
    let a=b::analyze(A::X64,0,&[0x0f]).unwrap();
    assert!(a.blocks.is_empty());assert_eq!(a.block_for_row(0),None);
    assert_eq!(a.page.consumed,0);
}
#[test]fn maximum_partition_and_terminal_transfers(){
    let a=b::analyze(A::X64,0,&vec![0xc3;4096]).unwrap();
    assert_eq!(a.blocks.len(),4096);
    for (i,x) in a.blocks.iter().enumerate(){assert_eq!((x.offset,x.length,x.first_row,x.row_count),(i,1,i,1));assert_eq!(a.block_for_row(i),Some(i));}
    assert_eq!(a.block_for_row(4096),None);
    let a=b::analyze(A::X64,0,&vec![0x90;4096]).unwrap();
    assert_eq!(a.blocks.len(),1);assert_eq!(a.blocks[0].length,4096);
    assert!(b::analyze(A::X64,0,&vec![0;4097]).is_err());
}
