use negrodroid_core::{cross_reference_index as i,cross_reference as x,instruction_route::Architecture as A,x86_decode::Segment};
use i::Query as Q;
#[test]fn bidirectional_exact_key_and_stable_ids(){
    let raw=[0x90,0x90,0x75,0xfd,0xe8,0xf7,0xff,0xff,0xff,0xc3];
    let idx=i::Index::open(A::X64,0x1000,&raw).unwrap();
    let from=idx.page(Q::SourceAddress(0x1002),0,128).unwrap();
    let to=idx.page(Q::TargetAddress(0x1001),0,128).unwrap();
    assert_eq!(from,to);assert_eq!(from.total,1);assert_eq!(from.matches[0].id,0);
    assert_eq!(idx.reference(0),Some(&from.matches[0].reference));
    assert_eq!(idx.page(Q::SourceRow(2),0,1).unwrap(),from);
    assert_eq!(idx.page(Q::TargetAddress(0x1000),0,1).unwrap().matches[0].id,1);
    assert_eq!(idx.page(Q::SourceAddress(0x1003),0,128).unwrap().total,0);
    assert!(idx.reference(2).is_none());
}
#[test]fn dense_incoming_pages_are_ordered_and_complete(){
    let mut raw=Vec::new();
    for i in 0..700i32{raw.push(0xe9);raw.extend_from_slice(&(3500-(i+1)*5).to_le_bytes());}
    raw.push(0xc3);
    let idx=i::Index::open(A::X64,0x1000,&raw).unwrap();
    let q=Q::TargetAddress(0x1000+3500);
    let mut start=0;let mut seen=Vec::new();
    loop{
        let p=idx.page(q,start,128).unwrap();assert_eq!(p.total,700);
        assert!(p.matches.len()<=128);seen.extend(p.matches.iter().map(|r|r.id));
        match p.next{Some(n)=>{assert_eq!(n,start+128);start=n},None=>break}
    }
    assert_eq!(seen,(0..700).collect::<Vec<_>>());
    let end=idx.page(q,700,1).unwrap();assert!(end.matches.is_empty()&&end.next.is_none());
    assert_eq!(idx.page(q,701,1),Err(i::Error::InvalidPage));
    assert_eq!(idx.page(q,0,0),Err(i::Error::InvalidPage));
    assert_eq!(idx.page(q,0,129),Err(i::Error::InvalidPage));
}
#[test]fn segment_offsets_are_not_absolute_addresses(){
    let raw=[0x64,0x48,0x8b,0x05,0,0,0,0,0x90];
    let idx=i::Index::open(A::X64,0x1000,&raw).unwrap();
    let p=idx.page(Q::SegmentOffset{segment:Segment::Fs,offset:0x1008},0,128).unwrap();
    assert_eq!(p.total,1);assert_eq!(p.matches[0].reference.location,x::Location::Unresolved);
    assert_eq!(idx.page(Q::TargetAddress(0x1008),0,128).unwrap().total,0);
    assert_eq!(idx.page(Q::SegmentOffset{segment:Segment::Gs,offset:0x1008},0,128).unwrap().total,0);
}
#[test]fn unresolved_buckets_and_unsigned_coordinates(){
    let raw:Vec<u8>=[0xd61f0000u32,0xd63f0000,0xd65f03c0].iter().flat_map(|v|v.to_le_bytes()).collect();
    let idx=i::Index::open(A::A64,0,&raw).unwrap();
    assert_eq!(idx.page(Q::Indirect,0,128).unwrap().total,2);
    assert_eq!(idx.page(Q::Overflow,0,128).unwrap().total,0);
    let idx=i::Index::open(A::X64,0,&[0xeb,0xfc]).unwrap();
    assert_eq!(idx.page(Q::Overflow,0,128).unwrap().total,1);
    assert_eq!(idx.page(Q::TargetAddress(0),0,128).unwrap().total,0);
    let pc=0xffff_ffff_ffff_ff00;
    let idx=i::Index::open(A::X64,pc,&[0xeb,0xfe]).unwrap();
    assert_eq!(idx.page(Q::TargetAddress(pc),0,128).unwrap().total,1);
    assert_eq!(idx.page(Q::SourceAddress(pc),0,128).unwrap().total,1);
}
#[test]fn empty_partial_and_invalid_requests(){
    let idx=i::Index::open(A::X64,0,&[0x0f]).unwrap();
    assert_eq!(idx.analysis().consumed,0);assert_eq!(idx.page(Q::Indirect,0,1).unwrap().total,0);
    assert_eq!(idx.page(Q::SourceRow(usize::MAX),0,128).unwrap().total,0);
    assert_eq!(idx.page(Q::TargetAddress(0),1,1),Err(i::Error::InvalidPage));
    assert!(i::Index::open(A::X64,0,&[]).is_err());
}
