use negrodroid_core::x86_decode::{self,Mode,Op,VectorWidth as W,BroadcastSource as S,WriteMask as M,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
type Form=(u8,u8,bool,u8,u16,u8,bool,bool,F);
// opcode, W, floating, lane bits, source tuple bits, min LL, memory-only, GPR, feature
const FORMS:[Form;16]=[
(0x18,0,true,32,32,0,false,false,F::Avx512F),(0x19,1,true,64,64,1,false,false,F::Avx512F),(0x19,0,true,32,64,1,false,false,F::Avx512Dq),
(0x1a,0,true,32,128,1,true,false,F::Avx512F),(0x1a,1,true,64,128,1,true,false,F::Avx512Dq),(0x1b,0,true,32,256,2,true,false,F::Avx512Dq),(0x1b,1,true,64,256,2,true,false,F::Avx512F),
(0x58,0,false,32,32,0,false,false,F::Avx512F),(0x59,1,false,64,64,0,false,false,F::Avx512F),(0x59,0,false,32,64,0,false,false,F::Avx512Dq),
(0x5a,0,false,32,128,1,true,false,F::Avx512F),(0x5a,1,false,64,128,1,true,false,F::Avx512Dq),(0x5b,0,false,32,256,2,true,false,F::Avx512Dq),(0x5b,1,false,64,256,2,true,false,F::Avx512F),
(0x7c,0,false,32,32,0,false,true,F::Avx512F),(0x7c,1,false,64,64,0,false,true,F::Avx512F)];
fn width(ll:u8)->W{match ll{0=>W::Bits128,1=>W::Bits256,_=>W::Bits512}}
fn enc(f:Form,d:u8,r:u8,ll:u8,flags:u8)->Vec<u8>{vec![0x62,0xf2^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),0x7d|(f.1<<7),(ll<<5)|8|flags,f.0,0xc0|((d&7)<<3)|(r&7)]}
fn mem(f:Form,d:u8,ll:u8,flags:u8,disp:u8)->Vec<u8>{let mut b=enc(f,d,0,ll,flags);b[5]=(b[5]&0x38)|0x40;b.push(disp);b}
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn expected(f:Form,ll:u8,d:u8,source:S,mask:M)->Op{Op::VectorBroadcast{floating:f.2,width:width(ll),lane_bits:f.3,block_bits:f.4,destination:d,source,mask,feature:f.8}}
fn check(i:&x86_decode::Instruction,f:Form,ll:u8){assert_eq!(i.avx_feature(),Some(f.8));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:f.8,vl:ll!=2}));}
#[test]fn vector_registers(){for f in FORMS{if f.6||f.7{continue;}for ll in f.5..=2{for d in 0..32{for r in 0..32{let i=one(0,&enc(f,d,r,ll,0));assert_eq!(i.op,expected(f,ll,d,S::Vector(r),M::None));check(&i,f,ll);}}}}}
#[test]fn gpr_registers(){for f in FORMS{if !f.7{continue;}for ll in f.5..=2{for d in 0..32{for r in 0..16{let i=one(0,&enc(f,d,r,ll,0));assert_eq!(i.op,expected(f,ll,d,S::Gpr(r),M::None));check(&i,f,ll);}}}}}
#[test]fn all_displacements(){for f in FORMS{if f.7{continue;}for ll in f.5..=2{for disp in 0..=255{let i=one(0,&mem(f,31,ll,0,disp));let m=match i.op{Op::VectorBroadcast{source:S::Memory(m),..}=>m,_=>panic!("not memory")};assert_eq!(m.displacement,i64::from(disp as i8)*i64::from(f.4/8));assert_eq!(i.op,expected(f,ll,31,S::Memory(m),M::None));check(&i,f,ll);}}}}
#[test]fn masks(){for f in FORMS{for ll in f.5..=2{for k in 1..8{for z in [0,128]{let mask=if z==0{M::Merge(k)}else{M::Zero(k)};if !f.6{let r=if f.7{15}else{31};let s=if f.7{S::Gpr(r)}else{S::Vector(r)};assert_eq!(one(0,&enc(f,31,r,ll,k|z)).op,expected(f,ll,31,s,mask));}if !f.7{let i=one(0,&mem(f,31,ll,k|z,128));let m=match i.op{Op::VectorBroadcast{source:S::Memory(m),..}=>m,_=>panic!("not memory")};assert_eq!(i.op,expected(f,ll,31,S::Memory(m),mask));}}}}}}
#[test]fn assembler_fixtures(){let samples=[
([0x62,0xf2,0x7d,0x48,0x18,0xcb],0),([0x62,0xf2,0xfd,0x48,0x19,0xcb],1),([0x62,0xf2,0x7d,0x48,0x19,0xcb],2),
([0x62,0xf2,0x7d,0x48,0x1a,8],3),([0x62,0xf2,0xfd,0x48,0x1a,8],4),([0x62,0xf2,0x7d,0x48,0x1b,8],5),([0x62,0xf2,0xfd,0x48,0x1b,8],6),
([0x62,0xf2,0x7d,0x48,0x58,0xcb],7),([0x62,0xf2,0xfd,0x48,0x59,0xcb],8),([0x62,0xf2,0x7d,0x48,0x59,0xcb],9),
([0x62,0xf2,0x7d,0x48,0x5a,8],10),([0x62,0xf2,0xfd,0x48,0x5a,8],11),([0x62,0xf2,0x7d,0x48,0x5b,8],12),([0x62,0xf2,0xfd,0x48,0x5b,8],13),
([0x62,0xf2,0x7d,0x48,0x7c,0xc8],14),([0x62,0xf2,0xfd,0x48,0x7c,0xc8],15)];
for (b,n) in samples{let f=FORMS[n];let i=one(0,&b);let s=if f.6{match i.op{Op::VectorBroadcast{source:S::Memory(m),..}=>{assert_eq!(m.base,Base::Register(0));assert_eq!(m.displacement,0);S::Memory(m)},_=>panic!("not memory")}}else if f.7{S::Gpr(0)}else{S::Vector(3)};assert_eq!(i.op,expected(f,2,1,s,M::None));check(&i,f,2);}}
#[test]fn reserved_widths_and_sources(){for f in FORMS{for ll in 0..f.5{reject(&if f.6{mem(f,1,ll,0,0)}else{enc(f,1,3,ll,0)});}let b=if f.6{mem(f,1,3,0,0)}else{enc(f,1,3,3,0)};reject(&b);if f.6{reject(&enc(f,1,3,2,0));}if f.7{reject(&mem(f,1,2,0,0));for r in 16..32{reject(&enc(f,1,r,2,0));}}}}
#[test]fn reserved_vvvv_and_flags(){for f in FORMS{let good=if f.6{mem(f,1,2,0,0)}else{enc(f,1,3,2,0)};for flag in [16,128]{let mut b=good.clone();b[3]|=flag;reject(&b);}for v in 1..32u8{let mut b=good.clone();b[2]^=(v&15)<<3;b[3]^=(v>>4)<<3;reject(&b);}}}
#[test]fn rip_and_truncation(){for f in FORMS{if f.7{continue;}let mut b=enc(f,1,0,2,0);b[5]=0x0d;b.extend([1,0,0,0]);assert!(matches!(one(0x1000,&b).op,Op::VectorBroadcast{source:S::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn legacy_byte_word_contracts(){for b in [[0x62,0xf2,0x7d,0x48,0x78,0xcb],[0x62,0xf2,0x7d,0x48,0x79,0xcb],[0x62,0xf2,0x7d,0x48,0x7a,0xcb],[0x62,0xf2,0x7d,0x48,0x7b,0xcb]]{let i=one(0,&b);assert_eq!(i.avx_feature(),Some(F::Avx512Bw));assert!(!matches!(i.op,Op::VectorBroadcast{..}));}}
#[test]fn mixed_stream(){let b=[0x62,0xf2,0x7d,0x48,0x18,0xcb,0x62,0xf2,0x7d,0x48,0x59,0xcb,0x62,0xf2,0xfd,0x48,0x7c,0xc8,0x90];let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(F::Avx512F),Some(F::Avx512Dq),Some(F::Avx512F),None]);}
