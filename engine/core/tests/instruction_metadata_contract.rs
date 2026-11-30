use negrodroid_core::{instruction_metadata as m,instruction_route::{Architecture as A,DecodeError},x86_decode as x86,thumb_decode as thumb};
fn u32at(b:&[u8],i:usize)->u32{u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
fn verify(arch:A,id:u8,pc:u64,b:&[u8],stop:u8,consumed:usize)->Vec<u16>{
    let out=m::encode(arch,pc,b).unwrap();
    assert_eq!(&out[..8],&[b'N',b'D',b'I',b'M',1,id,stop,0]);
    assert_eq!(u32at(&out,8) as usize,consumed);
    let count=u32at(&out,12);
    let(mut at,mut off)=(16,0);
    let mut families=Vec::new();
    for _ in 0..count{
        let addr=u64::from_le_bytes(out[at..at+8].try_into().unwrap());
        assert_eq!(addr,pc+off as u64);
        let len=out[at+8] as usize;
        let family=u16::from_le_bytes(out[at+9..at+11].try_into().unwrap());
        assert!(m::family_name(arch,family).is_some());
        assert!((1..=15).contains(&len));
        at+=11;assert_eq!(&out[at..at+len],&b[off..off+len]);at+=len;off+=len;
        families.push(family);
    }
    assert_eq!(off,consumed);assert_eq!(at,out.len());assert!(at<=m::MAX_OUTPUT);
    families
}
#[test]fn golden_wire_bytes(){
    let b=m::encode(A::X64,0x1000,&[0x90]).unwrap();
    assert_eq!(b,vec![78,68,73,77,1,2,0,0,1,0,0,0,1,0,0,0,0,16,0,0,0,0,0,0,1,1,0,144]);
}
#[test]fn x86_modes_share_families(){
    for (arch,id) in [(A::X86,1),(A::X64,2)]{assert_eq!(verify(arch,id,0x1000,&[0x90,0xc3],0,2),vec![1,2]);}
}
#[test]fn partial_x86_pages(){
    assert_eq!(verify(A::X64,2,0,&[0x90,0x0f],2,1),vec![1]);
    assert_eq!(verify(A::X64,2,0,&[0x90,0x66,0x66],1,1),vec![1]);
    assert!(verify(A::X64,2,0,&[0x0f],2,0).is_empty());
}
#[test]fn arm_known_and_unknown(){
    assert_eq!(verify(A::A32,3,0,&[0,0xf0,0x20,0xe3,0xff,0xff,0xff,0xff],0,8),vec![1,0]);
    assert_eq!(verify(A::A64,5,0,&[0x1f,0x20,0x03,0xd5,0xff,0xff,0xff,0xff],0,8),vec![1,0]);
}
#[test]fn thumb_mixed_widths(){
    let b=[0,0xbf,0,0xf0,0,0xf8];
    let ids=verify(A::Thumb,4,0,&b,0,6);assert_eq!(ids.len(),2);
    assert_eq!(m::family_name(A::Thumb,ids[0]),Some("Nop"));assert_eq!(m::family_name(A::Thumb,ids[1]),Some("Branch"));
}
#[test]fn arm_errors_remain_typed(){
    assert_eq!(m::encode(A::Thumb,0,&[0,0xf0]),Err(m::Error::Decode(DecodeError::Thumb(thumb::Error::Truncated{offset:0}))));
    assert_eq!(m::encode(A::A32,u64::from(u32::MAX)+1,&[0;4]),Err(m::Error::Decode(DecodeError::AddressWidth)));
    assert_eq!(m::encode(A::X64,u64::MAX,&[0x90]),Err(m::Error::Decode(DecodeError::X86(x86::Error::AddressOverflow))));
}
#[test]fn bounded_output(){
    let b=vec![0x90;m::MAX_INPUT];let out=m::encode(A::X64,0,&b).unwrap();assert_eq!(out.len(),m::MAX_OUTPUT);
    assert_eq!(verify(A::X64,2,0,&b,0,b.len()).len(),m::MAX_INPUT);
    assert_eq!(m::encode(A::X64,0,&[]),Err(m::Error::Length));
    assert_eq!(m::encode(A::X64,0,&vec![0;m::MAX_INPUT+1]),Err(m::Error::Length));
}
#[test]fn family_registry_is_frozen(){
    for (arch,max) in [(A::X86,119),(A::X64,119),(A::A32,13),(A::Thumb,17),(A::A64,25)]{
        let mut names=std::collections::BTreeSet::new();
        for id in 1..=max{assert!(names.insert(m::family_name(arch,id).unwrap()));}
        assert!(m::family_name(arch,max+1).is_none());
        assert_eq!(m::family_name(arch,0),if matches!(arch,A::X86|A::X64){None}else{Some("Unknown")});
    }
    assert_eq!(m::family_name(A::X64,61),Some("ScalarIntFpConvert"));
    assert_eq!(m::family_name(A::X64,59),Some("VexGather"));
}
#[test]fn representative_modern_x86_families(){
    let b=[0x62,0xf1,0x7c,0x4b,0x5a,0xca,0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f];
    let ids=verify(A::X64,2,0,&b,0,b.len());
    assert_eq!(ids.iter().map(|id|m::family_name(A::X64,*id).unwrap()).collect::<Vec<_>>(),vec!["VectorFpConvert","VectorGatherScatter"]);
}
#[test]fn deterministic_and_address_sensitive(){
    let b=[0x90,0x90,0x0f];let a=m::encode(A::X64,0x1000,&b).unwrap();
    for _ in 0..128{assert_eq!(m::encode(A::X64,0x1000,&b).unwrap(),a);}
    assert_ne!(m::encode(A::X64,0x2000,&b).unwrap(),a);
}
