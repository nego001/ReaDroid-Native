use negrodroid_core::{function_metadata_wire as w,instruction_route::Architecture as A};
fn u32b(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn u64b(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
fn record(b:&[u8],i:usize)->([u32;8],[u64;2]){
    let p=w::HEADER+i*w::RECORD;
    (std::array::from_fn(|j|u32b(b,p+j*4)),[u64b(b,p+32),u64b(b,p+40)])
}
const RAW:[u8;7]=[0xe8,1,0,0,0,0xc3,0xc3];
fn query(mode:u8,id:usize)->Vec<u8>{w::encode(A::X64,0x1000,&RAW,&[0x1000],mode,id,0,128).unwrap()}
#[test]fn header_and_function_records(){
    let b=query(1,0);
    assert_eq!(&b[..8],b"NDFN\x01\x02\0\x01");assert_eq!(u64b(&b,8),0x1000);
    assert_eq!([16,20,24,28,32,36,40,44,48,52,56,60,64,68].map(|p|u32b(&b,p)),[7,7,2,3,1,2,0,0,0,2,2,0,1,3]);
    assert_eq!(record(&b,0),([0,0,0,0,2,2,6,0],[0x1000,1]));
    assert_eq!(record(&b,1),([1,2,2,6,1,1,1,1],[0x1006,0]));
}
#[test]fn memberships_evidence_and_links(){
    assert_eq!(record(&query(2,0),0),([0,0,1,0,5,1,0,0],[0x1000,0]));
    assert_eq!(record(&query(2,0),1),([1,1,1,5,1,1,0,0],[0x1005,0]));
    assert_eq!(record(&query(3,0),0),([0,0,0,1,0,0,0,0],[0x1000,1]));
    assert_eq!(record(&query(4,0),0),([0;8],[0;2]));
    assert_eq!(record(&query(5,0),0),([1,0,0,0,0,0,0,0],[0;2]));
    assert_eq!(record(&query(5,1),0),([2,0,0,0,0,0,0,0],[0;2]));
    assert_eq!(record(&query(6,0),0),([1,5,0,0,8,0,0,0],[0;2]));
    assert_eq!(record(&query(8,0),0),([0,1,0,0,0,0,0,0],[0;2]));
    assert_eq!(record(&query(9,1),0),([1,0,0,0,0,0,0,0],[0;2]));
    assert_eq!(record(&query(10,2),0),([1,0,0,0,0,0,0,0],[0;2]));
    assert_eq!(query(7,0).len(),w::HEADER);
}
#[test]fn rejected_and_indirect_records(){
    let raw=[0xe8,0x20,0,0,0,0xc3];
    let b=w::encode(A::X64,0,&raw,&[0],3,0,0,1).unwrap();
    assert_eq!(record(&b,0),([0,0,0,1,1,0,0,1],[0,37]));
    let b=w::encode(A::X64,0,&raw,&[0],7,0,0,1).unwrap();
    assert_eq!(record(&b,0),([0,2,0,0,0,1,1,0],[37,0]));
    let raw=0xd63f0000u32.to_le_bytes();
    let b=w::encode(A::A64,0,&raw,&[0],3,0,0,1).unwrap();
    assert_eq!(record(&b,0),([0,0,0,1,5,0,0,2],[0,0]));
}
#[test]fn maximum_pages_and_terminal_cursor(){
    let mut raw=Vec::new();for _ in 0..600{raw.extend([0xe8,1,0,0,0,0xc3]);}raw.push(0xc3);
    let mut cursor=0;let mut seen=0;
    loop{
        let b=w::encode(A::X64,0,&raw,&[0],1,0,cursor,128).unwrap();
        assert_eq!(u32b(&b,52),601);
        let n=u32b(&b,56) as usize;
        assert_eq!(b.len(),w::HEADER+n*w::RECORD);
        for i in 0..n{assert_eq!(record(&b,i).0[0],seen);seen+=1;}
        let next=u32b(&b,60) as usize;if next==0{break}
        assert_eq!(b.len(),w::MAX_OUTPUT);assert_eq!(next,cursor+128);cursor=next;
    }
    assert_eq!(seen,601);
    assert_eq!(w::encode(A::X64,0,&raw,&[0],1,0,601,128).unwrap().len(),w::HEADER);
    assert!(w::encode(A::X64,0,&raw,&[0],1,0,602,128).is_err());
}
#[test]fn strict_queries_and_unsigned_coordinates(){
    for (mode,owner,start,limit) in [(0,0,0,1),(11,0,0,1),(1,1,0,1),(3,1,0,1),(7,1,0,1),(2,2,0,1),(4,1,0,1),(10,3,0,1),(1,0,0,0),(1,0,0,129),(1,0,3,1)]{
        assert_eq!(w::encode(A::X64,0,&RAW,&[0],mode,owner,start,limit),Err(w::Error::InvalidQuery));
    }
    let pc=u64::MAX-255;let b=w::encode(A::X64,pc,&[0xc3],&[pc],1,0,0,1).unwrap();assert_eq!(record(&b,0).1[0],pc);
    let b=w::encode(A::X64,0,&[0x0f],&[],1,0,0,1).unwrap();assert_eq!(b[6],2);assert_eq!(b.len(),w::HEADER);
}
#[test]fn cyclic_flags_and_shared_ownership(){
    let b=w::encode(A::X64,0,&[0xe8,0xfb,0xff,0xff,0xff,0xc3],&[0],1,0,0,1).unwrap();
    assert_eq!(record(&b,0).1[1],3);
    let raw=[0xeb,4,0xeb,2,0xc3,0x90,0xe8,1,0,0,0,0xc3,0xc3];
    let b=w::encode(A::X64,0,&raw,&[0,2],4,0,0,128).unwrap();
    assert_eq!(u32b(&b,52),2);assert_eq!(record(&b,0).0[0],0);assert_eq!(record(&b,1).0[0],1);
}
