//! Cross-family structural audit; not an exhaustive ISA validity oracle.
use negrodroid_core::x86_decode::{self,Mode,Stop,Error,Op,CpuFeature as F,MAX_BYTES};
fn audit(mode:Mode,pc:u64,b:&[u8])->x86_decode::Page{
    let p=x86_decode::decode(mode,pc,b).expect("valid window");
    assert!(p.consumed<=b.len());
    let mut off=0;
    for i in &p.instructions{
        let n=i.bytes.len();
        assert!((1..=15).contains(&n),"instruction length: {:x?}",i.bytes);
        assert!(off+n<=p.consumed);
        assert_eq!(i.address,pc+off as u64);
        assert_eq!(i.bytes,&b[off..off+n]);
        assert!(match mode{Mode::X86=>matches!(i.address_width,16|32),Mode::X64=>matches!(i.address_width,32|64)});
        off+=n;
    }
    assert_eq!(off,p.consumed);
    match p.stop{
        Stop::Complete=>assert_eq!(off,b.len()),
        Stop::Unsupported{offset}|Stop::Truncated{offset}=>{assert_eq!(offset,off);assert!(off<b.len());}
    }
    p
}
fn replay(mode:Mode,pc:u64,b:&[u8]){
    let p=audit(mode,pc,b);
    for i in &p.instructions{
        let q=audit(mode,i.address,&i.bytes);
        assert_eq!(q.stop,Stop::Complete);
        assert_eq!(q.instructions.as_slice(),std::slice::from_ref(i));
    }
}
fn evex(map:u8,w:u8,pp:u8,ll:u8,flags:u8,opcode:u8,modrm:u8)->[u8;12]{
    [0x62,0xf0|map,0x7c|pp|(w<<7),(ll<<5)|8|flags,opcode,modrm,0x60,0,0,0,0,0]
}
#[test]fn evex_register_prefix_matrix(){
    for map in [1,2,3,5,6]{for w in 0..2{for pp in 0..4{for ll in 0..4{for flags in [0,3,0x83,0x13]{for opcode in 0..=255{
        let b=evex(map,w,pp,ll,flags,opcode,0xcb);
        audit(Mode::X64,0x1000,&b);
    }}}}}}
}
#[test]fn evex_memory_prefix_matrix(){
    for map in [1,2,3,5,6]{for w in 0..2{for pp in 0..4{for ll in 0..4{for flags in [0,3,0x83,0x13]{for opcode in 0..=255{
        let b=evex(map,w,pp,ll,flags,opcode,0x4c);
        audit(Mode::X64,0x1000,&b);
    }}}}}}
}
#[test]fn vex_prefix_matrix(){
    for mode in [Mode::X86,Mode::X64]{for map in 1..=3{for w in 0..2{for pp in 0..4{for l in 0..2{for opcode in 0..=255{for m in [0xcb,0x4c]{
        let b=[0xc4,0xe0|map,0x78|(w<<7)|(l<<2)|pp,opcode,m,0x60,0,0,0,0,0];
        audit(mode,0x1000,&b);
    }}}}}}}
}
#[test]fn legacy_opcode_prefix_matrix(){
    for mode in [Mode::X86,Mode::X64]{for prefix in [None,Some(0x66),Some(0x67),Some(0xf0),Some(0xf2),Some(0xf3),Some(0x64),Some(0x48)]{for opcode in 0..=255{
        for secondary in [false,true]{for m in [0xc0,0x44]{
            let mut b=Vec::new();if let Some(x)=prefix{b.push(x);}if secondary{b.push(0x0f);}b.extend([opcode,m,0x24,0,0,0,0,0,0,0]);
            audit(mode,0x1000,&b);
        }}
    }}}
}
#[test]fn deterministic_mutation_and_replay(){
    let mut x=0x6a09e667f3bcc909u64;
    for n in 1..=32{for _ in 0..1024{
        let mut b=vec![0;n];
        for v in &mut b{x^=x<<13;x^=x>>7;x^=x<<17;*v=x as u8;}
        for mode in [Mode::X86,Mode::X64]{replay(mode,0x1000,&b);}
    }}
}
const KNOWN:&[&[u8]]=&[
    &[0x90], &[0xc5,0xf8,0x77], &[0x62,0xf1,0x6e,0x0b,0x58,0xcb],
    &[0x62,0xf1,0x7c,0x4b,0x5a,0xca],
    &[0x62,0xf1,0x7d,0x4b,0x5b,0xca],
    &[0x62,0xf3,0x7d,0x0b,0x04,0xca,0x1b],
    &[0x62,0xf1,0x6c,0x0b,0xc6,0xcb,0x1b],
    &[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f],
    &[0x62,0x02,0xfd,0x47,0xa3,0x7c,0xe0,0x80],
    &[0x62,0xf1,0x6c,0x4b,0xc2,0xcb,0x1f],
];
#[test]fn known_stream_replay_and_boundaries(){
    let mut b=Vec::new();
    for bytes in KNOWN{let p=audit(Mode::X64,0x1000,bytes);assert_eq!(p.stop,Stop::Complete,"{:x?}",bytes);assert_eq!(p.instructions.len(),1);b.extend_from_slice(bytes);}
    let p=audit(Mode::X64,0x1000,&b);assert_eq!(p.instructions.len(),KNOWN.len());assert_eq!(p.stop,Stop::Complete);replay(Mode::X64,0x1000,&b);
    for end in 1..=b.len(){audit(Mode::X64,0x1000,&b[..end]);}
}
#[test]fn known_valid_truncation_preserves_prefix(){
    for bytes in KNOWN{
        for n in 1..bytes.len(){
            let mut b=vec![0x90];b.extend_from_slice(&bytes[..n]);
            let p=audit(Mode::X64,0,&b);
            assert_eq!(p.stop,Stop::Truncated{offset:1},"{:x?}",b);
            assert_eq!(p.consumed,1);
        }
    }
}
#[test]fn invalid_prefix_never_resynchronizes(){
    for b in [&[0x90,0x66,0x66,0x90][..],&[0x90,0x62,0xf0,0x7c,0x48,0x58,0xc0,0x90],&[0x90,0x62,0xf2,0x7d,0x48,0x92,0x4c,0xa0,0x7f,0x90]]{
        let p=audit(Mode::X64,0,b);assert_eq!(p.stop,Stop::Unsupported{offset:1});assert_eq!(p.instructions.len(),1);assert_eq!(p.consumed,1);
    }
}
#[test]fn window_limits_and_addresses(){
    assert_eq!(x86_decode::decode(Mode::X64,0,&[]),Err(Error::Length));
    assert_eq!(x86_decode::decode(Mode::X64,0,&vec![0x90;MAX_BYTES+1]),Err(Error::Length));
    assert_eq!(x86_decode::decode(Mode::X64,u64::MAX,&[0x90]),Err(Error::AddressOverflow));
    assert_eq!(x86_decode::decode(Mode::X86,u32::MAX as u64,&[0x90,0x90]),Err(Error::AddressOverflow));
    let p=audit(Mode::X64,0x1000,&vec![0x90;MAX_BYTES]);assert_eq!(p.instructions.len(),MAX_BYTES);
    assert_eq!(audit(Mode::X86,u32::MAX as u64,&[0x90]).stop,Stop::Complete);
}
#[test]fn representative_feature_metadata(){
    for b in &KNOWN[2..]{let p=audit(Mode::X64,0,b);assert_eq!(p.stop,Stop::Complete);let i=&p.instructions[0];let req=i.avx512_requirements().expect("EVEX feature");assert_eq!(i.avx_feature(),Some(req.extension));assert_eq!(req.extension,F::Avx512F);
        if matches!(i.op,Op::ScalarFpArithmetic{..}){assert!(!req.vl);}
        assert_eq!(i.bmi_feature(),None);assert_eq!(i.adx_feature(),None);assert_eq!(i.sse_feature(),None);
    }
}
