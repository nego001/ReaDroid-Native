use negrodroid_core::{instruction_operand_wire as w,instruction_route::Architecture as A};
fn u32at(b:&[u8],n:usize)->u32{u32::from_le_bytes(b[n..n+4].try_into().unwrap())}
fn u64at(b:&[u8],n:usize)->u64{u64::from_le_bytes(b[n..n+8].try_into().unwrap())}
fn parse(b:&[u8])->Vec<(u64,u16,u8,u8,Vec<(u8,Vec<u8>)>)>{
    assert_eq!(&b[..5],b"NDOP\x01");assert_eq!(b[7],0);
    let mut rows=Vec::new();let mut at=16;let mut offset=0;
    for _ in 0..u32at(b,12){
        let addr=u64at(b,at);let off=u16::from_le_bytes(b[at+8..at+10].try_into().unwrap());
        let len=b[at+10];let state=b[at+11];let count=b[at+12];
        assert_eq!(usize::from(off),offset);assert!(len>0);assert!(state<=2);
        assert!(count<=8);assert!(state==0||count==0);assert_eq!(b[at+13],0);
        at+=14;offset+=usize::from(len);let mut values=Vec::new();
        for _ in 0..count{
            let tag=b[at];let n=usize::from(b[at+1]);at+=2;
            assert!((1..=19).contains(&tag));assert!(n>0);
            values.push((tag,b[at..at+n].to_vec()));at+=n;
        }
        rows.push((addr,off,len,state,values));
    }
    assert_eq!(at,b.len());assert_eq!(offset,u32at(b,8) as usize);rows
}
fn values(arch:A,input:&[u8])->Vec<(u8,Vec<u8>)>{parse(&w::encode(arch,0,input).unwrap()).remove(0).4}
#[test]fn frozen_nop_wire(){
    assert_eq!(w::encode(A::X64,0x1000,&[0x90]).unwrap(),vec![78,68,79,80,1,2,0,0,1,0,0,0,1,0,0,0,0,16,0,0,0,0,0,0,0,0,1,0,0,0]);
}
#[test]fn explicit_register_and_immediate(){
    let v=values(A::X64,&[0x48,0x83,0xc0,0xff]);
    assert_eq!(v[0],(1,vec![0,64,0]));assert_eq!(v[1].0,4);
    assert_eq!(u64at(&v[1].1,0),u64::MAX);assert_eq!(u64at(&v[1].1,8),255);
    assert_eq!(&v[1].1[16..],&[8,0]);
}
#[test]fn distinction_between_projection_states(){
    let b=w::encode(A::A64,0,&[0x1f,0x20,0x03,0xd5,255,255,255,255]).unwrap();
    let rows=parse(&b);assert_eq!(rows[0].3,0);assert_eq!(rows[1].3,1);
    assert!(rows.iter().all(|r|r.4.is_empty()));
    let b=w::encode(A::X64,0,&[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f]).unwrap();
    assert_eq!(parse(&b)[0].3,2);
}
#[test]fn target_address_and_overflow_are_distinct(){
    let a=values(A::A64,&0x14000000u32.to_le_bytes());
    let b=values(A::A64,&0x17ffffffu32.to_le_bytes());
    assert_eq!(a,vec![(6,vec![0;9])]);assert_eq!(b,vec![(6,vec![1,0,0,0,0,0,0,0,0])]);
}
#[test]fn arm_register_classes(){
    let v=values(A::A64,&0xf10007ffu32.to_le_bytes());
    assert_eq!(v[0],(3,vec![2,1,31]));assert_eq!(v[1],(3,vec![1,1,31]));
    assert_eq!(values(A::Thumb,&[0x2a,0x21])[0],(2,vec![1]));
}
#[test]fn vector_width_and_mask(){
    let v=values(A::X64,&[0x62,0x01,0x0c,0xc7,0x58,0xfd]);
    assert_eq!(v[0],(15,vec![31,0,2,2,7]));
    assert_eq!(v[1],(15,vec![30,0,2,0,0]));
}
#[test]fn memory_signed_displacement_and_segment(){
    let v=values(A::X64,&[0x64,0x48,0x8b,0x43,0xf8]);
    assert_eq!(v[1].0,5);let m=&v[1].1;
    assert_eq!(&m[..4],&[1,3,255,1]);assert_eq!(u64at(m,4),(-8i64) as u64);
    assert_eq!(&m[21..],&[64,64,5]);
}
#[test]fn partial_and_unsigned_address(){
    let b=w::encode(A::X64,u64::MAX-2,&[0x90,0x0f]).unwrap();
    assert_eq!(b[6],2);assert_eq!(parse(&b)[0].0,u64::MAX-2);
    let b=w::encode(A::X64,0,&[0x0f]).unwrap();assert_eq!(b.len(),16);assert!(parse(&b).is_empty());
    let b=w::encode(A::X64,0,&[0x90,0x66,0x66]).unwrap();assert_eq!(b[6],1);
}
#[test]fn all_architectures_and_bounded_pages(){
    for (a,id,bytes) in [(A::X86,1,&[0x90][..]),(A::X64,2,&[0x90][..]),(A::A32,3,&[0,0xf0,0x20,0xe3][..]),(A::Thumb,4,&[0,0xbf][..]),(A::A64,5,&[0x1f,0x20,3,0xd5][..])]{
        let b=w::encode(a,0,bytes).unwrap();assert_eq!(b[5],id);assert_eq!(parse(&b).len(),1);
    }
    let b=w::encode(A::X64,0,&[0x90;4096]).unwrap();assert_eq!(b.len(),16+14*4096);assert_eq!(parse(&b).len(),4096);assert!(b.len()<=w::MAX_OUTPUT);
    assert_eq!(w::encode(A::X64,0,&[]),Err(w::Error::Length));assert_eq!(w::encode(A::X64,0,&[0;4097]),Err(w::Error::Length));
    assert!(w::encode(A::Thumb,0,&[0,0xf0]).is_err());
}
#[test]fn deterministic_wire(){
    let b=[0x90,0x48,0x83,0xc0,0xff,0x0f];let a=w::encode(A::X64,0x1000,&b).unwrap();
    for _ in 0..128{assert_eq!(w::encode(A::X64,0x1000,&b).unwrap(),a);}
    assert_ne!(w::encode(A::X64,0x2000,&b).unwrap(),a);
}
