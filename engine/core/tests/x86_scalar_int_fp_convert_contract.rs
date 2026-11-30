use negrodroid_core::x86_decode::{self,Mode,Op,ConversionKind as K,ConversionOperand as V,VectorFpControl as C,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
type Form=(u8,u8,u8,u8,bool,K);
const FORMS:[Form;24]=[
(0x2a,0x2,32,32,true,K::IntToFloat),
(0x2d,0x2,32,32,true,K::FloatToIntRounded),
(0x2c,0x2,32,32,true,K::FloatToIntTruncated),
(0x7b,0x2,32,32,false,K::IntToFloat),
(0x79,0x2,32,32,false,K::FloatToIntRounded),
(0x78,0x2,32,32,false,K::FloatToIntTruncated),
(0x2a,0x82,32,64,true,K::IntToFloat),
(0x2d,0x82,32,64,true,K::FloatToIntRounded),
(0x2c,0x82,32,64,true,K::FloatToIntTruncated),
(0x7b,0x82,32,64,false,K::IntToFloat),
(0x79,0x82,32,64,false,K::FloatToIntRounded),
(0x78,0x82,32,64,false,K::FloatToIntTruncated),
(0x2a,0x3,64,32,true,K::IntToFloat),
(0x2d,0x3,64,32,true,K::FloatToIntRounded),
(0x2c,0x3,64,32,true,K::FloatToIntTruncated),
(0x7b,0x3,64,32,false,K::IntToFloat),
(0x79,0x3,64,32,false,K::FloatToIntRounded),
(0x78,0x3,64,32,false,K::FloatToIntTruncated),
(0x2a,0x83,64,64,true,K::IntToFloat),
(0x2d,0x83,64,64,true,K::FloatToIntRounded),
(0x2c,0x83,64,64,true,K::FloatToIntTruncated),
(0x7b,0x83,64,64,false,K::IntToFloat),
(0x79,0x83,64,64,false,K::FloatToIntRounded),
(0x78,0x83,64,64,false,K::FloatToIntTruncated),
];
fn to_fp(f:Form)->bool{f.5==K::IntToFloat}
fn enc(f:Form,d:u8,a:u8,r:u8,ll:u8,flags:u8)->Vec<u8>{vec![0x62,0xf1^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|4|f.1,(ll<<5)|((!(a>>4)&1)<<3)|flags,f.0,0xc0|((d&7)<<3)|(r&7)]}
fn mem(f:Form,d:u8,a:u8,disp:u8)->Vec<u8>{let mut b=enc(f,d,a,0,0,0);b[5]=(b[5]&0x38)|0x40;b.push(disp);b}
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);let i=p.instructions.into_iter().next().unwrap();assert_eq!(i.avx_feature(),Some(F::Avx512F));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:F::Avx512F,vl:false}));i}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn expected(f:Form,d:u8,a:u8,s:V,c:C)->Op{Op::ScalarIntFpConvert{kind:f.5,signed:f.4,float_bits:f.2,int_bits:f.3,destination:if to_fp(f){V::Xmm(d)}else{V::Gpr(d)},source1:if to_fp(f){Some(a)}else{None},source2:s,control:c}}
fn source(f:Form,r:u8)->V{if to_fp(f){V::Gpr(r)}else{V::Xmm(r)}}
fn controls(f:Form)->Vec<(u8,C)>{if to_fp(f)&&f.2==64&&f.3==32{vec![]}else if f.5==K::FloatToIntTruncated{vec![(0,C::Sae)]}else{vec![(0,C::NearestSae),(1,C::DownSae),(2,C::UpSae),(3,C::ZeroSae)]}}
fn limits(f:Form)->(u8,u8,u8){if to_fp(f){(32,32,16)}else{(16,1,32)}}
fn memory(i:&x86_decode::Instruction)->x86_decode::Memory{match i.op{Op::ScalarIntFpConvert{source2:V::Memory(m),..}=>m,_=>panic!("not memory")}}
#[test]fn register_matrix(){for f in FORMS{let (ds,as_,rs)=limits(f);for d in 0..ds{for a in 0..as_{for r in 0..rs{let i=one(0,&enc(f,d,a,r,0,0));assert_eq!(i.op,expected(f,d,a,source(f,r),C::Default));}}}}}
#[test]fn controlled_register_matrix(){for f in FORMS{let (ds,as_,rs)=limits(f);for (ll,c) in controls(f){for d in 0..ds{for a in 0..as_{for r in 0..rs{let i=one(0,&enc(f,d,a,r,ll,16));assert_eq!(i.op,expected(f,d,a,source(f,r),c));}}}}}}
#[test]fn compressed_disp8(){for f in FORMS{let (d,a)=if to_fp(f){(31,30)}else{(15,0)};let scale=i64::from(if to_fp(f){f.3}else{f.2})/8;for disp in 0..=255{let i=one(0,&mem(f,d,a,disp));let m=memory(&i);assert_eq!(m.base,Base::Register(0));assert_eq!(m.displacement,i64::from(disp as i8)*scale);assert_eq!(i.op,expected(f,d,a,V::Memory(m),C::Default));}}}
#[test]fn assembler_register_fixtures(){let cases:[[u8;6];24]=[
[0x62,0xe1,0x6e,0,0x2a,0xc8],
[0x62,0xb1,0x7e,8,0x2d,0xc2],
[0x62,0xb1,0x7e,8,0x2c,0xc2],
[0x62,0xe1,0x6e,0,0x7b,0xc8],
[0x62,0xb1,0x7e,8,0x79,0xc2],
[0x62,0xb1,0x7e,8,0x78,0xc2],
[0x62,0xe1,0xee,0,0x2a,0xc8],
[0x62,0xb1,0xfe,8,0x2d,0xc2],
[0x62,0xb1,0xfe,8,0x2c,0xc2],
[0x62,0xe1,0xee,0,0x7b,0xc8],
[0x62,0xb1,0xfe,8,0x79,0xc2],
[0x62,0xb1,0xfe,8,0x78,0xc2],
[0x62,0xe1,0x6f,0,0x2a,0xc8],
[0x62,0xb1,0x7f,8,0x2d,0xc2],
[0x62,0xb1,0x7f,8,0x2c,0xc2],
[0x62,0xe1,0x6f,0,0x7b,0xc8],
[0x62,0xb1,0x7f,8,0x79,0xc2],
[0x62,0xb1,0x7f,8,0x78,0xc2],
[0x62,0xe1,0xef,0,0x2a,0xc8],
[0x62,0xb1,0xff,8,0x2d,0xc2],
[0x62,0xb1,0xff,8,0x2c,0xc2],
[0x62,0xe1,0xef,0,0x7b,0xc8],
[0x62,0xb1,0xff,8,0x79,0xc2],
[0x62,0xb1,0xff,8,0x78,0xc2],
];for (n,b) in cases.into_iter().enumerate(){let f=FORMS[n];let i=one(0,&b);let (d,a,r)=if to_fp(f){(17,18,0)}else{(0,0,18)};assert_eq!(i.op,expected(f,d,a,source(f,r),C::Default));}}
#[test]fn assembler_controls(){let cases:[([u8;6],usize,C);12]=[
([0x62,0xe1,0xee,0x10,0x2a,0xc8],6,C::NearestSae),
([0x62,0xb1,0x7e,0x38,0x2d,0xc2],1,C::DownSae),
([0x62,0xb1,0x7e,0x18,0x2c,0xc2],2,C::Sae),
([0x62,0xe1,0xee,0x10,0x7b,0xc8],9,C::NearestSae),
([0x62,0xb1,0x7e,0x38,0x79,0xc2],4,C::DownSae),
([0x62,0xb1,0x7e,0x18,0x78,0xc2],5,C::Sae),
([0x62,0xe1,0xef,0x10,0x2a,0xc8],18,C::NearestSae),
([0x62,0xb1,0x7f,0x38,0x2d,0xc2],13,C::DownSae),
([0x62,0xb1,0x7f,0x18,0x2c,0xc2],14,C::Sae),
([0x62,0xe1,0xef,0x10,0x7b,0xc8],21,C::NearestSae),
([0x62,0xb1,0x7f,0x38,0x79,0xc2],16,C::DownSae),
([0x62,0xb1,0x7f,0x18,0x78,0xc2],17,C::Sae),
];for (b,n,c) in cases{let f=FORMS[n];let i=one(0,&b);let (d,a,r)=if to_fp(f){(17,18,0)}else{(0,0,18)};assert_eq!(i.op,expected(f,d,a,source(f,r),c));}}
#[test]fn assembler_memory(){for (b,n,d,a,disp) in [(&[0x62,0xe1,0x6e,0,0x2a,0x48,0x7f][..],0,17,18,508),(&[0x62,0xe1,0xef,0,0x2a,0x48,0x80][..],18,17,18,-1024),(&[0x62,0xf1,0x7e,8,0x2c,0x40,0x7f][..],2,0,0,508),(&[0x62,0xf1,0xff,8,0x78,0x40,0x80][..],23,0,0,-1024)]{let i=one(0,b);let m=memory(&i);assert_eq!(m.displacement,disp);assert_eq!(i.op,expected(FORMS[n],d,a,V::Memory(m),C::Default));}}
#[test]fn invalid_mask_and_control(){for f in FORMS{let a=if to_fp(f){2}else{0};for k in 1..8{reject(&enc(f,1,a,3,0,k));reject(&enc(f,1,a,3,0,k|128));}reject(&enc(f,1,a,3,0,128));for ll in 1..4{reject(&enc(f,1,a,3,ll,0));}for ll in 0..4{if !controls(f).iter().any(|(n,_)|*n==ll){reject(&enc(f,1,a,3,ll,16));}}let mut b=mem(f,1,a,0);b[3]|=16;reject(&b);}}
#[test]fn reserved_register_extensions(){for f in FORMS{if to_fp(f){for r in 16..32{reject(&enc(f,1,2,r,0,0));}}else{for d in 16..32{reject(&enc(f,d,0,3,0,0));}for a in 1..32{reject(&enc(f,1,a,3,0,0));}}}}
#[test]fn address_and_truncation(){for f in FORMS{let a=if to_fp(f){2}else{0};let mut b=mem(f,1,a,0);b[5]=0x0d;b.truncate(6);b.extend([1,0,0,0]);let i=one(0x1000,&b);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100b)));let mut p=vec![0x67];p.extend(&b);let i=one(0x1_0000_1000,&p);assert_eq!(memory(&i).base,Base::Eip);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100c)));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn mixed_stream(){let mut b=enc(FORMS[0],31,30,15,0,0);b.extend(enc(FORMS[23],15,0,31,0,16));b.extend([0x62,0xf1,0x7c,0x4b,0x5a,0xca,0x90]);let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);assert!(matches!(p.instructions[0].op,Op::ScalarIntFpConvert{destination:V::Xmm(31),source1:Some(30),source2:V::Gpr(15),..}));assert!(matches!(p.instructions[1].op,Op::ScalarIntFpConvert{destination:V::Gpr(15),source2:V::Xmm(31),control:C::Sae,..}));assert!(matches!(p.instructions[2].op,Op::VectorFpConvert{..}));}
