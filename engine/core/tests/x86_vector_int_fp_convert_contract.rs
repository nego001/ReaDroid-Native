use negrodroid_core::x86_decode::{self,Mode,Op,VectorWidth as W,VectorOperand as V,VectorFpControl as C,WriteMask as M,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
type Form=(u8,u8,u8,u8,bool,bool,bool); // opcode, pp/W, src bits, dst bits, to_float, signed, trunc
const FORMS:[Form;24]=[
(0x5b,0x0,32,32,true,true,false),
(0xe6,0x2,32,64,true,true,false),
(0x7a,0x3,32,32,true,false,false),
(0x7a,0x2,32,64,true,false,false),
(0x5b,0x80,64,32,true,true,false),
(0xe6,0x82,64,64,true,true,false),
(0x7a,0x83,64,32,true,false,false),
(0x7a,0x82,64,64,true,false,false),
(0x5b,0x1,32,32,false,true,false),
(0x79,0x0,32,32,false,false,false),
(0x5b,0x2,32,32,false,true,true),
(0x78,0x0,32,32,false,false,true),
(0xe6,0x83,64,32,false,true,false),
(0x79,0x80,64,32,false,false,false),
(0xe6,0x81,64,32,false,true,true),
(0x78,0x80,64,32,false,false,true),
(0x7b,0x1,32,64,false,true,false),
(0x79,0x1,32,64,false,false,false),
(0x7a,0x1,32,64,false,true,true),
(0x78,0x1,32,64,false,false,true),
(0x7b,0x81,64,64,false,true,false),
(0x79,0x81,64,64,false,false,false),
(0x7a,0x81,64,64,false,true,true),
(0x78,0x81,64,64,false,false,true),
];
fn width(ll:u8)->W{match ll{0=>W::Bits128,1=>W::Bits256,_=>W::Bits512}}
fn enc(f:Form,d:u8,a:u8,r:u8,ll:u8,flags:u8)->Vec<u8>{vec![0x62,0xf1^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|4|f.1,(ll<<5)|((!(a>>4)&1)<<3)|flags,f.0,0xc0|((d&7)<<3)|(r&7)]}
fn mem(f:Form,d:u8,ll:u8,flags:u8,disp:u8)->Vec<u8>{let mut b=enc(f,d,0,0,ll,flags);b[5]=(b[5]&0x38)|0x40;b.push(disp);b}
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn mask(flags:u8)->M{if flags&7==0{M::None}else if flags&128!=0{M::Zero(flags&7)}else{M::Merge(flags&7)}}
fn feature(f:Form)->F{if (if f.4{f.2}else{f.3})==64{F::Avx512Dq}else{F::Avx512F}}
fn expected(f:Form,ll:u8,d:u8,s:V,flags:u8,c:C)->Op{let w=width(ll);let small=if ll==2{W::Bits256}else{W::Bits128};Op::VectorIntFpConvert{to_float:f.4,signed:f.5,truncated:f.6,source_bits:f.2,destination_bits:f.3,width:w,destination_width:if f.3<f.2{small}else{w},source_width:if f.2<f.3{small}else{w},destination:d,source2:s,mask:mask(flags),broadcast:flags&16!=0&&matches!(s,V::Memory(_)),control:c,feature:feature(f)}}
fn check(i:&x86_decode::Instruction,f:Form,ll:u8){assert_eq!(i.avx_feature(),Some(feature(f)));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:feature(f),vl:ll!=2}));}
fn memory(i:&x86_decode::Instruction)->x86_decode::Memory{match i.op{Op::VectorIntFpConvert{source2:V::Memory(m),..}=>m,_=>panic!("not memory")}}
fn controls(f:Form)->Vec<(u8,C)>{if f.4&&f.2==32&&f.3==64{vec![]}else if f.6{vec![(0,C::Sae)]}else{vec![(0,C::NearestSae),(1,C::DownSae),(2,C::UpSae),(3,C::ZeroSae)]}}
#[test]fn register_matrix(){for f in FORMS{for ll in 0..3{for d in 0..32{for r in 0..32{let i=one(0,&enc(f,d,0,r,ll,3));assert_eq!(i.op,expected(f,ll,d,V::Register(r),3,C::Default));check(&i,f,ll);}}}}}
#[test]fn controlled_register_matrix(){for f in FORMS{for (ll,c) in controls(f){for d in 0..32{for r in 0..32{let i=one(0,&enc(f,d,0,r,ll,19));assert_eq!(i.op,expected(f,2,d,V::Register(r),19,c));check(&i,f,2);}}}}}
#[test]fn full_disp8(){for f in FORMS{for ll in 0..3{let scale=if f.2<f.3{8i64<<ll}else{16i64<<ll};for disp in 0..=255{let i=one(0,&mem(f,31,ll,7,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*scale);assert_eq!(i.op,expected(f,ll,31,V::Memory(m),7,C::Default));check(&i,f,ll);}}}}
#[test]fn broadcast_disp8(){for f in FORMS{for ll in 0..3{for disp in 0..=255{let i=one(0,&mem(f,31,ll,23,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*i64::from(f.2/8));assert_eq!(i.op,expected(f,ll,31,V::Memory(m),23,C::Default));check(&i,f,ll);}}}}
#[test]fn all_masks(){for f in FORMS{for ll in 0..3{for flags in std::iter::once(0).chain((1..8).flat_map(|k|[k,k|128])){let i=one(0,&enc(f,31,0,29,ll,flags));assert_eq!(i.op,expected(f,ll,31,V::Register(29),flags,C::Default));for bc in [0,16]{let i=one(0,&mem(f,31,ll,flags|bc,127));assert_eq!(i.op,expected(f,ll,31,V::Memory(memory(&i)),flags|bc,C::Default));}}}}}
#[test]fn assembler_register_fixtures(){let cases:[[u8;6];24]=[
[0x62,0xf1,0x7c,0x4b,0x5b,0xca],
[0x62,0xf1,0x7e,0x4b,0xe6,0xca],
[0x62,0xf1,0x7f,0x4b,0x7a,0xca],
[0x62,0xf1,0x7e,0x4b,0x7a,0xca],
[0x62,0xf1,0xfc,0x4b,0x5b,0xca],
[0x62,0xf1,0xfe,0x4b,0xe6,0xca],
[0x62,0xf1,0xff,0x4b,0x7a,0xca],
[0x62,0xf1,0xfe,0x4b,0x7a,0xca],
[0x62,0xf1,0x7d,0x4b,0x5b,0xca],
[0x62,0xf1,0x7c,0x4b,0x79,0xca],
[0x62,0xf1,0x7e,0x4b,0x5b,0xca],
[0x62,0xf1,0x7c,0x4b,0x78,0xca],
[0x62,0xf1,0xff,0x4b,0xe6,0xca],
[0x62,0xf1,0xfc,0x4b,0x79,0xca],
[0x62,0xf1,0xfd,0x4b,0xe6,0xca],
[0x62,0xf1,0xfc,0x4b,0x78,0xca],
[0x62,0xf1,0x7d,0x4b,0x7b,0xca],
[0x62,0xf1,0x7d,0x4b,0x79,0xca],
[0x62,0xf1,0x7d,0x4b,0x7a,0xca],
[0x62,0xf1,0x7d,0x4b,0x78,0xca],
[0x62,0xf1,0xfd,0x4b,0x7b,0xca],
[0x62,0xf1,0xfd,0x4b,0x79,0xca],
[0x62,0xf1,0xfd,0x4b,0x7a,0xca],
[0x62,0xf1,0xfd,0x4b,0x78,0xca],
];for (n,b) in cases.into_iter().enumerate(){let f=FORMS[n];let i=one(0,&b);assert_eq!(i.op,expected(f,2,1,V::Register(2),3,C::Default));check(&i,f,2);}}
#[test]fn assembler_broadcast_fixtures(){let cases:[[u8;7];24]=[
[0x62,0xf1,0x7c,0x5b,0x5b,0x48,0x7f],
[0x62,0xf1,0x7e,0x5b,0xe6,0x48,0x7f],
[0x62,0xf1,0x7f,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0x7e,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0xfc,0x5b,0x5b,0x48,0x7f],
[0x62,0xf1,0xfe,0x5b,0xe6,0x48,0x7f],
[0x62,0xf1,0xff,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0xfe,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0x7d,0x5b,0x5b,0x48,0x7f],
[0x62,0xf1,0x7c,0x5b,0x79,0x48,0x7f],
[0x62,0xf1,0x7e,0x5b,0x5b,0x48,0x7f],
[0x62,0xf1,0x7c,0x5b,0x78,0x48,0x7f],
[0x62,0xf1,0xff,0x5b,0xe6,0x48,0x7f],
[0x62,0xf1,0xfc,0x5b,0x79,0x48,0x7f],
[0x62,0xf1,0xfd,0x5b,0xe6,0x48,0x7f],
[0x62,0xf1,0xfc,0x5b,0x78,0x48,0x7f],
[0x62,0xf1,0x7d,0x5b,0x7b,0x48,0x7f],
[0x62,0xf1,0x7d,0x5b,0x79,0x48,0x7f],
[0x62,0xf1,0x7d,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0x7d,0x5b,0x78,0x48,0x7f],
[0x62,0xf1,0xfd,0x5b,0x7b,0x48,0x7f],
[0x62,0xf1,0xfd,0x5b,0x79,0x48,0x7f],
[0x62,0xf1,0xfd,0x5b,0x7a,0x48,0x7f],
[0x62,0xf1,0xfd,0x5b,0x78,0x48,0x7f],
];for (n,b) in cases.into_iter().enumerate(){let f=FORMS[n];let i=one(0,&b);let m=memory(&i);assert_eq!(m.base,Base::Register(0));assert_eq!(m.displacement,127*i64::from(f.2/8));assert_eq!(i.op,expected(f,2,1,V::Memory(m),19,C::Default));check(&i,f,2);}}
#[test]fn invalid_fields(){for f in FORMS{for ll in 0..3{for v in 1..32{reject(&enc(f,1,v,3,ll,3));}reject(&enc(f,1,0,3,ll,128));}reject(&enc(f,1,0,3,3,3));reject(&mem(f,1,3,19,0));let valid=controls(f);for ll in 0..4{if !valid.iter().any(|(n,_)|*n==ll){reject(&enc(f,1,0,3,ll,19));}}}}
#[test]fn addresses_and_truncation(){for f in FORMS{let mut b=enc(f,1,0,0,0,3);b[5]=0x0d;b.extend([1,0,0,0]);let i=one(0x1000,&b);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100b)));let mut p=vec![0x67];p.extend(&b);let i=one(0x1_0000_1000,&p);assert_eq!(memory(&i).base,Base::Eip);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100c)));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn mixed_stream(){let mut b=enc(FORMS[1],31,0,29,2,3);b.extend(enc(FORMS[19],31,0,29,0,19));b.extend([0x62,0xf1,0x7c,0x4b,0x5a,0xca,0x90]);let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);assert!(matches!(p.instructions[0].op,Op::VectorIntFpConvert{to_float:true,destination_width:W::Bits512,source_width:W::Bits256,..}));assert!(matches!(p.instructions[1].op,Op::VectorIntFpConvert{signed:false,truncated:true,control:C::Sae,feature:F::Avx512Dq,..}));assert!(matches!(p.instructions[2].op,Op::VectorFpConvert{..}));}
