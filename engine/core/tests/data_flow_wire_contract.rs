use negrodroid_core::{data_flow_wire as w,instruction_route::Architecture as A,local_def_use as l};
fn u32b(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn u64b(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
fn rec(b:&[u8],i:usize)->([u32;4],[u64;4]){
    let p=w::HEADER+i*w::RECORD;
    (std::array::from_fn(|j|u32b(b,p+j*4)),std::array::from_fn(|j|u64b(b,p+16+j*8)))
}
const RAW:[u8;7]=[0x89,0xd8,0x48,0x89,0xc1,0x90,0xc3];
fn query(mode:u8,owner:usize)->Vec<u8>{w::encode(A::X64,0x1000,&RAW,mode,owner,0,128).unwrap()}
#[test]fn header_and_catalogs(){
    let b=query(1,0);
    assert_eq!(&b[..8],b"NDDF\x01\x02\0\x01");assert_eq!(u64b(&b,8),0x1000);
    assert_eq!([16,20,24,28,32,36,40,44,48,52,56,60].map(|p|u32b(&b,p)),[7,7,4,1,0,0,4,4,0,0,0,0]);
    assert_eq!(rec(&b,0),([0,0,0,0],[0x1000,0,2,2]));
    assert_eq!(rec(&b,1),([1,0,0,0],[0x1002,2,3,2]));
    assert_eq!(rec(&query(10,0),0),([0,0,4,0],[0x1000,0,7,0]));
}
#[test]fn accesses_and_local_provenance(){
    let b=query(2,0);assert_eq!(rec(&b,0),([0,0,0,0],[0,0xffffffff,0xffffffff00000000,u64::MAX]));
    assert_eq!(rec(&b,1),([0,3,0,0],[0xffffffff,0,0,0]));
    assert_eq!(rec(&query(3,1),0),([1,0,2,0],[u64::MAX,0xffffffff00000000,0,0]));
    assert_eq!(rec(&query(3,0),0),([0,3,1,0],[0xffffffff,0,0,0]));
}
#[test]fn reaching_links_and_inputs(){
    let b=query(4,1);assert_eq!(u32b(&b,52),3);assert!(u32b(&b,56)>0);
    assert_eq!(rec(&b,0),([1,0,2,0],[u64::MAX,0xffffffff00000000,0,0]));
    let b=query(5,0);assert_eq!(u32b(&b,40),4);assert_eq!(rec(&b,0),([0,0,1,0],[u64::MAX,0,0,0]));
    let raw=[0xc3,0xeb,0xfe];let b=w::encode(A::X64,0,&raw,5,1,0,128).unwrap();
    assert_eq!(u32b(&b,52),0);assert_eq!(b.len(),w::HEADER);
}
#[test]fn liveness_modes_and_boundary_flags(){
    for mode in 6..=9{let b=query(mode,0);assert!(u32b(&b,56)>0);assert_eq!(u32b(&b,52),if mode>=8{8}else{0});}
    let b=query(6,0);assert_eq!(u32b(&b,40),14);assert_eq!(rec(&b,0),([0,2,0,0],[u64::MAX,0,0,0]));
    let b=query(7,0);assert_eq!(rec(&b,0),([0,0,0,0],[u64::MAX,0,0,0]));
    let raw=[0xe8,0,0,0,0,0xc3];let b=w::encode(A::X64,0,&raw,6,0,0,128).unwrap();assert_eq!(u32b(&b,52),4);
}
#[test]fn bounded_pages_and_invalid_queries(){
    let raw=vec![0x90;4096];
    let b=w::encode(A::X64,0,&raw,1,0,0,128).unwrap();assert_eq!(b.len(),w::MAX_OUTPUT);assert_eq!(u32b(&b,48),128);
    let b=w::encode(A::X64,0,&raw,1,0,4095,128).unwrap();assert_eq!(rec(&b,0).0[0],4095);assert_eq!(u32b(&b,48),0);
    assert_eq!(w::encode(A::X64,0,&raw,1,0,4096,128).unwrap().len(),w::HEADER);
    for (m,o,s,n) in [(0,0,0,1),(11,0,0,1),(1,1,0,1),(10,1,0,1),(2,4,0,1),(5,1,0,1),(6,4,0,1),(1,0,5,1),(1,0,0,0),(1,0,0,129)]{
        assert_eq!(w::encode(A::X64,0,&RAW,m,o,s,n),Err(w::Error::InvalidQuery));
    }
}
#[test]fn coverage_and_unsigned_addresses(){
    let raw:Vec<u8>=[0xffffffffu32,0xd503201f].iter().flat_map(|n|n.to_le_bytes()).collect();
    let b=w::encode(A::A64,0,&raw,1,0,0,128).unwrap();assert_eq!(rec(&b,0).0[2],1);assert_eq!(rec(&b,1).0[2],0);
    let b=w::encode(A::X64,u64::MAX-255,&[0xc3],1,0,0,1).unwrap();assert_eq!(rec(&b,0).1[0],u64::MAX-255);
    let b=w::encode(A::X64,0,&[0x0f],1,0,0,1).unwrap();assert_eq!(b[6],2);assert_eq!(b.len(),w::HEADER);
}
#[test]fn expensive_engine_failure_does_not_disable_other_modes(){
    let mut raw=Vec::new();for _ in 0..1000{raw.extend([1,0x30]);}
    assert_eq!(w::encode(A::Thumb,0,&raw,3,999,0,128),Err(w::Error::Local(l::Error::Budget)));
    assert!(w::encode(A::Thumb,0,&raw,2,999,0,128).is_ok());
    assert!(w::encode(A::Thumb,0,&raw,6,999,0,128).is_ok());
}
