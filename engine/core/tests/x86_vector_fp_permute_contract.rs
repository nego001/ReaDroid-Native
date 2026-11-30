use negrodroid_core::x86_decode::{self,Mode,Op,VectorWidth as W,VectorOperand as V,VectorFpPermuteKind as K,WriteMask as M,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
type Form=(u8,u8,u8,K,bool,bool,bool);
const FORMS:[Form;13]=[
(3,4,32,K::WithinLaneImmediate,true,true,false),(3,5,64,K::WithinLaneImmediate,true,true,false),
(2,12,32,K::WithinLaneVariable,false,false,false),(2,13,64,K::WithinLaneVariable,false,false,false),
(2,22,32,K::AcrossLanesVariable,false,false,true),(2,22,64,K::AcrossLanesVariable,false,false,true),
(3,1,64,K::AcrossLanesImmediate,true,true,true),
(2,0x77,32,K::IndexDestination,false,false,false),(2,0x77,64,K::IndexDestination,false,false,false),
(2,0x7f,32,K::TableDestination,false,false,false),(2,0x7f,64,K::TableDestination,false,false,false),
(3,0x23,32,K::ShuffleBlocks128,false,true,true),(3,0x23,64,K::ShuffleBlocks128,false,true,true)];
fn widths(f:Form)->std::ops::Range<u8>{(if f.6{1}else{0})..3}
fn width(ll:u8)->W{match ll{0=>W::Bits128,1=>W::Bits256,_=>W::Bits512}}
fn enc(f:Form,d:u8,a:u8,r:u8,ll:u8,flags:u8,imm:u8)->Vec<u8>{let mut b=vec![0x62,(0xf0|f.0)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|5|if f.2==64{128}else{0},(ll<<5)|((!(a>>4)&1)<<3)|flags,f.1,0xc0|((d&7)<<3)|(r&7)];if f.5{b.push(imm);}b}
fn mem(f:Form,d:u8,a:u8,ll:u8,flags:u8,imm:u8,disp:u8)->Vec<u8>{let mut b=enc(f,d,a,0,ll,flags,imm);b[5]=(b[5]&0x38)|0x40;b.insert(6,disp);b}
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn mask(flags:u8)->M{if flags&7==0{M::None}else if flags&128!=0{M::Zero(flags&7)}else{M::Merge(flags&7)}}
fn expected(f:Form,ll:u8,d:u8,a:u8,s:V,flags:u8,imm:u8)->Op{Op::VectorFpPermute{kind:f.3,width:width(ll),lane_bits:f.2,destination:d,source1:if f.4{None}else{Some(a)},source2:s,immediate:if f.5{Some(imm)}else{None},mask:mask(flags),broadcast:flags&16!=0}}
fn check(i:&x86_decode::Instruction,ll:u8){assert_eq!(i.avx_feature(),Some(F::Avx512F));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:F::Avx512F,vl:ll!=2}));}
fn memory(i:&x86_decode::Instruction)->x86_decode::Memory{match i.op{Op::VectorFpPermute{source2:V::Memory(m),..}=>m,_=>panic!("not memory")}}
#[test]fn binary_register_matrix(){for f in FORMS{if f.4{continue;}for ll in widths(f){for d in 0..32{for a in 0..32{for r in 0..32{let i=one(0,&enc(f,d,a,r,ll,3,255));assert_eq!(i.op,expected(f,ll,d,a,V::Register(r),3,255));check(&i,ll);}}}}}}
#[test]fn unary_register_matrix(){for f in FORMS{if !f.4{continue;}for ll in widths(f){for d in 0..32{for r in 0..32{let i=one(0,&enc(f,d,0,r,ll,3,255));assert_eq!(i.op,expected(f,ll,d,0,V::Register(r),3,255));check(&i,ll);}}}}}
#[test]fn all_immediate_bytes(){for f in FORMS{if !f.5{continue;}let a=if f.4{0}else{30};for ll in widths(f){for imm in 0..=255{let i=one(0,&enc(f,31,a,29,ll,3,imm));assert_eq!(i.op,expected(f,ll,31,a,V::Register(29),3,imm));}}}}
#[test]fn normal_disp8(){for f in FORMS{let a=if f.4{0}else{30};for ll in widths(f){for disp in 0..=255{let i=one(0,&mem(f,31,a,ll,7,5,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*(16i64<<ll));assert_eq!(i.op,expected(f,ll,31,a,V::Memory(m),7,5));check(&i,ll);}}}}
#[test]fn broadcast_disp8(){for f in FORMS{let a=if f.4{0}else{30};for ll in widths(f){for disp in 0..=255{let i=one(0,&mem(f,31,a,ll,23,5,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*i64::from(f.2/8));assert_eq!(i.op,expected(f,ll,31,a,V::Memory(m),23,5));}}}}
#[test]fn all_masks(){for f in FORMS{let a=if f.4{0}else{30};for ll in widths(f){for flags in std::iter::once(0).chain((1..8).flat_map(|k|[k,k|128])){let i=one(0,&enc(f,31,a,29,ll,flags,5));assert_eq!(i.op,expected(f,ll,31,a,V::Register(29),flags,5));for bc in [0,16]{let i=one(0,&mem(f,31,a,ll,flags|bc,5,127));assert_eq!(i.op,expected(f,ll,31,a,V::Memory(memory(&i)),flags|bc,5));}}}}}
#[test]fn assembler_fixtures(){let cases:&[(&[u8],usize,u8,u8,u8,i64)]=&[
(&[0x62,0xf3,0x7d,0x0b,4,0xca,0x1b],0,0,3,2,0),
(&[0x62,0xf3,0xfd,0xab,5,0xca,0xff],1,1,131,2,0),
(&[0x62,0xf3,0x7d,0x5b,4,8,0x1b],0,2,19,0,0),
(&[0x62,0xf3,0xfd,0x1b,5,8,0xff],1,0,19,0,0),
(&[0x62,0xf2,0x6d,0x0b,12,0xcb],2,0,3,3,0),
(&[0x62,0xf2,0xed,0xab,13,0xcb],3,1,131,3,0),
(&[0x62,0xf2,0x6d,0x5b,12,0x48,0x7f],2,2,19,0,508),
(&[0x62,0xf2,0xed,0x5b,13,0x48,0x80],3,2,19,0,-1024),
(&[0x62,0xf2,0x6d,0x2b,22,0xcb],4,1,3,3,0),
(&[0x62,0xf2,0xed,0x4b,22,0xcb],5,2,3,3,0),
(&[0x62,0xf3,0xfd,0x2b,1,0xca,0xff],6,1,3,2,0),
(&[0x62,0xf3,0xfd,0x5b,1,8,0x1b],6,2,19,0,0),
(&[0x62,0xf2,0x6d,0x0b,0x77,0xcb],7,0,3,3,0),
(&[0x62,0xf2,0xed,0xab,0x77,0xcb],8,1,131,3,0),
(&[0x62,0xf2,0x6d,0x4b,0x7f,0xcb],9,2,3,3,0),
(&[0x62,0xf2,0xed,0x5b,0x7f,0x48,0x80],10,2,19,0,-1024),
(&[0x62,0xf3,0x6d,0x2b,0x23,0xcb,0x1b],11,1,3,3,0),
(&[0x62,0xf3,0xed,0x4b,0x23,0xcb,0xff],12,2,3,3,0),
(&[0x62,0xf3,0x6d,0x5b,0x23,0x48,0x7f,0x1b],11,2,19,0,508),
(&[0x62,0xf3,0xed,0x3b,0x23,8,0x1b],12,1,19,0,0)];
for &(b,n,ll,flags,r,disp) in cases{let f=FORMS[n];let i=one(0,b);let s=if b[5]>>6!=3{let m=memory(&i);assert_eq!(m.base,Base::Register(0));assert_eq!(m.displacement,disp);V::Memory(m)}else{V::Register(r)};assert_eq!(i.op,expected(f,ll,1,if f.4{0}else{2},s,flags,*b.last().unwrap()));check(&i,ll);}}
#[test]fn invalid_fields(){for f in FORMS{let a=if f.4{0}else{2};for ll in widths(f){reject(&enc(f,1,a,3,ll,19,5));reject(&enc(f,1,a,3,ll,128,5));if f.4{for v in 1..32{reject(&enc(f,1,v,3,ll,3,5));}}}if f.6{reject(&enc(f,1,a,3,0,3,5));reject(&mem(f,1,a,0,19,5,0));}reject(&enc(f,1,a,3,3,3,5));reject(&mem(f,1,a,3,3,5,0));}}
#[test]fn addresses_and_truncation(){for f in FORMS{let a=if f.4{0}else{2};let ll=widths(f).start;let mut b=enc(f,1,a,0,ll,3,5);b[5]=0x0d;b.splice(6..6,[1,0,0,0]);let i=one(0x1000,&b);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x1000+b.len() as u64+1)));let mut p=vec![0x67];p.extend(&b);let i=one(0x1_0000_1000,&p);assert_eq!(memory(&i).base,Base::Eip);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x1000+p.len() as u64+1)));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn roles_and_mixed_stream(){let mut b=enc(FORMS[7],31,30,29,0,0,0);b.extend(enc(FORMS[10],31,30,29,0,0,0));b.extend(enc(FORMS[2],31,30,29,0,0,0));b.extend(enc(FORMS[4],31,30,29,1,0,0));b.extend([0x62,0xf2,0x6d,0x2b,0x36,0xcb,0x90]);let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),6);for (i,kind) in [K::IndexDestination,K::TableDestination,K::WithinLaneVariable,K::AcrossLanesVariable].into_iter().enumerate(){assert!(matches!(p.instructions[i].op,Op::VectorFpPermute{kind:k,destination:31,source1:Some(30),source2:V::Register(29),..} if k==kind));}assert!(matches!(p.instructions[4].op,Op::WideOrganize{..}));}
