use negrodroid_core::{cross_reference_wire as w,instruction_route::Architecture as A};
fn u16b(b:&[u8],p:usize)->u16{u16::from_le_bytes(b[p..p+2].try_into().unwrap())}
fn u32b(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn u64b(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
#[test]fn frozen_header_and_reference_layout(){
    let raw=[0x90,0x90,0x75,0xfd,0xe8,0xf7,0xff,0xff,0xff,0xc3];
    let b=w::encode(A::X64,0x1000,&raw,3,0,0x1001,0,128).unwrap();
    assert_eq!(&b[..8],b"NDXR\x01\x02\0\0");assert_eq!(u64b(&b,8),0x1000);
    assert_eq!([16,20,24,28,32,36,40,44,48].map(|p|u32b(&b,p)),[10,10,2,0,0,0,1,1,0]);
    assert_eq!(&b[52..56],&[3,0,0,0]);assert_eq!(u64b(&b,56),0x1001);
    assert_eq!(b.len(),96);assert_eq!(u32b(&b,64),0);
    assert_eq!([u16b(&b,68),u16b(&b,70)],[2,2]);assert_eq!(u64b(&b,72),0x1002);
    assert_eq!(&b[80..88],&[2,255,1,1,0,1,1,5]);assert_eq!(u64b(&b,88),0x1001);
    let s=w::encode(A::X64,0x1000,&raw,1,0,0x1002,0,1).unwrap();
    assert_eq!(&s[64..],&b[64..]);
    let s=w::encode(A::X64,0x1000,&raw,2,0,2,0,1).unwrap();assert_eq!(&s[64..],&b[64..]);
}
#[test]fn maximum_page_and_terminal_cursor(){
    let mut raw=Vec::new();
    for i in 0..700i32{raw.push(0xe9);raw.extend_from_slice(&(3500-(i+1)*5).to_le_bytes());}
    raw.push(0xc3);
    let mut start=0;let mut seen=Vec::new();
    loop{
        let b=w::encode(A::X64,0,&raw,3,0,3500,start,128).unwrap();
        assert_eq!(u32b(&b,40),700);assert_eq!(u32b(&b,36),start as u32);
        let count=u32b(&b,44) as usize;assert_eq!(b.len(),64+count*32);assert!(b.len()<=w::MAX_OUTPUT);
        for n in 0..count{seen.push(u32b(&b,64+n*32));}
        if b[7]==0{assert_eq!(u32b(&b,48),0);break}
        assert_eq!(count,128);assert_eq!(b.len(),w::MAX_OUTPUT);start=u32b(&b,48) as usize;
    }
    assert_eq!(seen,(0..700).collect::<Vec<_>>());
    let b=w::encode(A::X64,0,&raw,3,0,3500,700,128).unwrap();assert_eq!(b.len(),64);assert_eq!(b[7],0);
    assert!(w::encode(A::X64,0,&raw,3,0,3500,701,128).is_err());
}
#[test]fn segmented_indirect_overflow_and_partial_are_distinct(){
    let b=w::encode(A::X64,0x1000,&[0x64,0x48,0x8b,0x05,0,0,0,0,0x90],4,5,0x1008,0,1).unwrap();
    assert_eq!(&b[82..86],&[5,2,5,5]);assert_eq!(u64b(&b,88),0x1008);
    let b=w::encode(A::A64,0,&0xd61f0000u32.to_le_bytes(),5,0,0,0,1).unwrap();
    assert_eq!(&b[82..86],&[1,4,0,5]);assert_eq!(u64b(&b,88),0);
    let b=w::encode(A::X64,0,&[0xeb,0xfc],6,0,0,0,1).unwrap();assert_eq!(&b[82..86],&[1,3,0,5]);
    let b=w::encode(A::X64,0,&[0xeb,0,0x0f],3,0,2,0,1).unwrap();assert_eq!(b[6],2);assert_eq!(b[85],3);
}
#[test]fn strict_requests_and_unsigned_addresses(){
    let pc=0xffff_ffff_ffff_ff00;
    let b=w::encode(A::X64,pc,&[0xeb,0xfe],3,0,pc,0,1).unwrap();
    assert_eq!(u64b(&b,8),pc);assert_eq!(u64b(&b,56),pc);assert_eq!(u64b(&b,72),pc);assert_eq!(u64b(&b,88),pc);
    for (mode,seg,key) in [(0,0,0),(7,0,0),(1,1,0),(2,0,4096),(4,0,0),(4,7,0),(5,0,1),(6,1,0)]{
        assert_eq!(w::encode(A::X64,0,&[0x90],mode,seg,key,0,1),Err(w::Error::InvalidQuery));
    }
    assert!(w::encode(A::X64,0,&[0x90],1,0,0,0,0).is_err());
    assert!(w::encode(A::X64,0,&[0x90],1,0,0,0,129).is_err());
    assert!(w::encode(A::X64,0,&[],1,0,0,0,1).is_err());
    assert!(w::encode(A::X64,0,&vec![0;4097],1,0,0,0,1).is_err());
}
#[test]fn empty_and_architecture_codes(){
    for (a,raw,code) in [(A::X86,vec![0x90],1),(A::X64,vec![0x90],2),(A::A32,0xe1a00000u32.to_le_bytes().to_vec(),3),(A::Thumb,vec![0,0xbf],4),(A::A64,0xd503201fu32.to_le_bytes().to_vec(),5)]{
        let b=w::encode(a,0,&raw,1,0,0,0,128).unwrap();assert_eq!(b.len(),64);assert_eq!(b[5],code);assert_eq!(u32b(&b,24),0);
    }
    let b=w::encode(A::A64,0,&0xffffffffu32.to_le_bytes(),1,0,0,0,1).unwrap();assert_eq!(u32b(&b,28),1);
    let b=w::encode(A::X64,0,&[0x0f],1,0,0,0,1).unwrap();assert_eq!(b[6],2);assert_eq!(u32b(&b,20),0);
}
