use negrodroid_core::x86_decode::{self,Mode,Op,VectorWidth as W,VectorOperand as V,VectorFpControl as C,WriteMask as M,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
type Form=(bool,bool,u8); // widening, scalar, prefix
const FORMS:[Form;4]=[(true,false,0),(false,false,0x81),(true,true,2),(false,true,0x83)];
fn widths(f:Form)->std::ops::Range<u8>{0..if f.1{1}else{3}}
fn width(ll:u8)->W{match ll{0=>W::Bits128,1=>W::Bits256,_=>W::Bits512}}
fn enc(f:Form,d:u8,a:u8,r:u8,ll:u8,flags:u8)->Vec<u8>{vec![0x62,0xf1^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|4|f.2,(ll<<5)|((!(a>>4)&1)<<3)|flags,0x5a,0xc0|((d&7)<<3)|(r&7)]}
fn mem(f:Form,d:u8,a:u8,ll:u8,flags:u8,disp:u8)->Vec<u8>{let mut b=enc(f,d,a,0,ll,flags);b[5]=(b[5]&0x38)|0x40;b.push(disp);b}
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn mask(flags:u8)->M{if flags&7==0{M::None}else if flags&128!=0{M::Zero(flags&7)}else{M::Merge(flags&7)}}
fn expected(f:Form,ll:u8,d:u8,a:u8,s:V,flags:u8,c:C)->Op{let w=width(ll);let small=if ll==2{W::Bits256}else{W::Bits128};let (destination_width,source_width)=if f.0{(w,small)}else{(small,w)};Op::VectorFpConvert{widening:f.0,scalar:f.1,width:w,destination_width,source_width,destination:d,source1:if f.1{Some(a)}else{None},source2:s,mask:mask(flags),broadcast:flags&16!=0&&matches!(s,V::Memory(_)),control:c}}
fn check(i:&x86_decode::Instruction,f:Form,ll:u8){assert_eq!(i.avx_feature(),Some(F::Avx512F));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:F::Avx512F,vl:!f.1&&ll!=2}));}
fn memory(i:&x86_decode::Instruction)->x86_decode::Memory{match i.op{Op::VectorFpConvert{source2:V::Memory(m),..}=>m,_=>panic!("not memory")}}
fn controls(f:Form)->Vec<(u8,C)>{if f.0{vec![(0,C::Sae)]}else{vec![(0,C::NearestSae),(1,C::DownSae),(2,C::UpSae),(3,C::ZeroSae)]}}
#[test]fn packed_register_matrix(){for f in [FORMS[0],FORMS[1]]{for ll in widths(f){for d in 0..32{for r in 0..32{let i=one(0,&enc(f,d,0,r,ll,3));assert_eq!(i.op,expected(f,ll,d,0,V::Register(r),3,C::Default));check(&i,f,ll);}}}}}
#[test]fn scalar_register_matrix(){for f in [FORMS[2],FORMS[3]]{for d in 0..32{for a in 0..32{for r in 0..32{let i=one(0,&enc(f,d,a,r,0,3));assert_eq!(i.op,expected(f,0,d,a,V::Register(r),3,C::Default));check(&i,f,0);}}}}}
#[test]fn controlled_registers(){for f in FORMS{let out=if f.1{0}else{2};for (ll,c) in controls(f){for d in 0..32{for a in 0..if f.1{32}else{1}{for r in 0..32{let i=one(0,&enc(f,d,a,r,ll,19));assert_eq!(i.op,expected(f,out,d,a,V::Register(r),19,c));check(&i,f,out);}}}}}}
#[test]fn full_disp8(){for f in FORMS{let a=if f.1{30}else{0};for ll in widths(f){let scale=if f.1{if f.0{4}else{8}}else if f.0{8i64<<ll}else{16i64<<ll};for disp in 0..=255{let i=one(0,&mem(f,31,a,ll,7,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*scale);assert_eq!(i.op,expected(f,ll,31,a,V::Memory(m),7,C::Default));check(&i,f,ll);}}}}
#[test]fn broadcast_disp8(){for f in [FORMS[0],FORMS[1]]{for ll in widths(f){for disp in 0..=255{let i=one(0,&mem(f,31,0,ll,23,disp));let m=memory(&i);assert_eq!(m.displacement,i64::from(disp as i8)*if f.0{4}else{8});assert_eq!(i.op,expected(f,ll,31,0,V::Memory(m),23,C::Default));check(&i,f,ll);}}}}
#[test]fn masks(){for f in FORMS{let a=if f.1{30}else{0};for ll in widths(f){for flags in std::iter::once(0).chain((1..8).flat_map(|k|[k,k|128])){let i=one(0,&enc(f,31,a,29,ll,flags));assert_eq!(i.op,expected(f,ll,31,a,V::Register(29),flags,C::Default));let i=one(0,&mem(f,31,a,ll,flags,127));assert_eq!(i.op,expected(f,ll,31,a,V::Memory(memory(&i)),flags,C::Default));if !f.1{let i=one(0,&mem(f,31,0,ll,flags|16,127));assert_eq!(i.op,expected(f,ll,31,0,V::Memory(memory(&i)),flags|16,C::Default));}}}}}
#[test]fn assembler_fixtures(){let cases:&[(&[u8],usize,u8,u8,C,i64)]=&[
(&[0x62,0xf1,0x7c,0x0b,0x5a,0xca],0,0,3,C::Default,0),
(&[0x62,0xf1,0x7c,0xab,0x5a,0xca],0,1,131,C::Default,0),
(&[0x62,0xf1,0x7c,0x4b,0x5a,0xca],0,2,3,C::Default,0),
(&[0x62,0xf1,0x7c,0x5b,0x5a,0x48,0x7f],0,2,19,C::Default,508),
(&[0x62,0xf1,0x7c,0x1b,0x5a,0xca],0,2,19,C::Sae,0),
(&[0x62,0xf1,0xfd,0x0b,0x5a,0xca],1,0,3,C::Default,0),
(&[0x62,0xf1,0xfd,0xab,0x5a,0xca],1,1,131,C::Default,0),
(&[0x62,0xf1,0xfd,0x4b,0x5a,0xca],1,2,3,C::Default,0),
(&[0x62,0xf1,0xfd,0x5b,0x5a,0x48,0x80],1,2,19,C::Default,-1024),
(&[0x62,0xf1,0xfd,0x1b,0x5a,0xca],1,2,19,C::NearestSae,0),
(&[0x62,0xf1,0xfd,0x3b,0x5a,0xca],1,2,19,C::DownSae,0),
(&[0x62,0xf1,0xfd,0x5b,0x5a,0xca],1,2,19,C::UpSae,0),
(&[0x62,0xf1,0xfd,0x7b,0x5a,0xca],1,2,19,C::ZeroSae,0),
(&[0x62,0xf1,0x6e,0x0b,0x5a,0xcb],2,0,3,C::Default,0),
(&[0x62,0xf1,0x6e,0x8b,0x5a,0x48,0x7f],2,0,131,C::Default,508),
(&[0x62,0xf1,0x6e,0x1b,0x5a,0xcb],2,0,19,C::Sae,0),
(&[0x62,0xf1,0xef,0x0b,0x5a,0xcb],3,0,3,C::Default,0),
(&[0x62,0xf1,0xef,0x8b,0x5a,0x48,0x80],3,0,131,C::Default,-1024),
(&[0x62,0xf1,0xef,0x1b,0x5a,0xcb],3,0,19,C::NearestSae,0),
(&[0x62,0xf1,0xef,0x3b,0x5a,0xcb],3,0,19,C::DownSae,0),
(&[0x62,0xf1,0xef,0x5b,0x5a,0xcb],3,0,19,C::UpSae,0),
(&[0x62,0xf1,0xef,0x7b,0x5a,0xcb],3,0,19,C::ZeroSae,0)];
for &(b,n,ll,flags,c,disp) in cases{let f=FORMS[n];let i=one(0,b);let s=if b[5]>>6!=3{let m=memory(&i);assert_eq!(m.base,Base::Register(0));assert_eq!(m.displacement,disp);V::Memory(m)}else{V::Register(if f.1{3}else{2})};assert_eq!(i.op,expected(f,ll,1,if f.1{2}else{0},s,flags,c));check(&i,f,ll);}}
#[test]fn invalid_fields(){for f in FORMS{let a=if f.1{2}else{0};if !f.1{for v in 1..32{reject(&enc(f,1,v,3,0,3));}}if f.1{for ll in 1..4{reject(&enc(f,1,a,3,ll,3));reject(&mem(f,1,a,ll,3,0));}reject(&mem(f,1,a,0,19,0));}if f.0{for ll in 1..4{reject(&enc(f,1,a,3,ll,19));}}reject(&mem(f,1,a,3,3,0));reject(&enc(f,1,a,3,0,128));let mut b=enc(f,1,a,3,0,3);b[2]^=128;reject(&b);}}
#[test]fn rip_eip_and_truncation(){for f in FORMS{let a=if f.1{2}else{0};let mut b=enc(f,1,a,0,0,3);b[5]=0x0d;b.extend([1,0,0,0]);let i=one(0x1000,&b);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100b)));let mut p=vec![0x67];p.extend(&b);let i=one(0x1_0000_1000,&p);assert_eq!(memory(&i).base,Base::Eip);assert_eq!(memory(&i).rip_target,Some(Target::Address(0x100c)));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn mixed_stream(){let mut b=enc(FORMS[0],31,0,29,2,3);b.extend(enc(FORMS[3],31,30,29,2,19));b.extend([0x62,0xf3,0x7d,0x0b,4,0xca,0x1b,0x90]);let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);assert!(matches!(p.instructions[0].op,Op::VectorFpConvert{destination_width:W::Bits512,source_width:W::Bits256,source1:None,..}));assert!(matches!(p.instructions[1].op,Op::VectorFpConvert{source1:Some(30),control:C::UpSae,..}));assert!(matches!(p.instructions[2].op,Op::VectorFpPermute{..}));}
