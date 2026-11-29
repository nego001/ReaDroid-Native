use negrodroid_core::x86_decode::{self,Mode,Op,WideArithmeticKind as K,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
const FORMS:[(u8,u8,u8,K,u8,u8,F);12]=[
(2,0x40,0,K::MultiplyLow,32,32,F::Avx512F),(2,0x40,128,K::MultiplyLow,64,64,F::Avx512Dq),
(2,0x28,128,K::MultiplyEvenDwords{signed:true},32,64,F::Avx512F),(1,0xf4,128,K::MultiplyEvenDwords{signed:false},32,64,F::Avx512F),
(2,0x39,0,K::Extremum{maximum:false,signed:true},32,32,F::Avx512F),(2,0x39,128,K::Extremum{maximum:false,signed:true},64,64,F::Avx512F),
(2,0x3b,0,K::Extremum{maximum:false,signed:false},32,32,F::Avx512F),(2,0x3b,128,K::Extremum{maximum:false,signed:false},64,64,F::Avx512F),
(2,0x3d,0,K::Extremum{maximum:true,signed:true},32,32,F::Avx512F),(2,0x3d,128,K::Extremum{maximum:true,signed:true},64,64,F::Avx512F),
(2,0x3f,0,K::Extremum{maximum:true,signed:false},32,32,F::Avx512F),(2,0x3f,128,K::Extremum{maximum:true,signed:false},64,64,F::Avx512F)];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn reg(map:u8,op:u8,p:u8,d:u8,a:u8,r:u8,p2:u8)->[u8;6]{[0x62,(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|5|p,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)]}
fn expected(k:K,w:W,ib:u8,ob:u8,d:u8,a:u8,s:V,m:M,bc:bool,f:F)->Op{Op::WideArithmetic{kind:k,width:w,input_bits:ib,output_bits:ob,destination:d,source1:a,source2:s,mask:m,broadcast:bc,feature:f}}
fn check(i:&x86_decode::Instruction,f:F,w:W){assert_eq!(i.avx_feature(),Some(f));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:f,vl:w!=W::Bits512}));}
#[test]fn register_matrix(){for (map,op,p,k,ib,ob,f) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{let i=one(0,&reg(map,op,p,d,a,r,(ll as u8)<<5));assert_eq!(i.op,expected(k,w,ib,ob,d,a,V::Register(r),M::None,false,f));check(&i,f,w);}}}}}}
#[test]fn memory_matrix(){for (map,op,p,k,ib,ob,f) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..=255u8{for bc in [false,true]{let mut b=reg(map,op,p,1,2,0,((ll as u8)<<5)|if bc{16}else{0}).to_vec();b[5]=0x48;b.push(d);let i=one(0,&b);let m=match i.op{Op::WideArithmetic{source2:V::Memory(m),..}=>m,_=>panic!("not memory")};assert_eq!(m.displacement,i64::from(d as i8)*if bc{i64::from(ob/8)}else{16i64<<ll});assert_eq!(i.op,expected(k,w,ib,ob,1,2,V::Memory(m),M::None,bc,f));check(&i,f,w);}}}}}
#[test]fn register_masks(){for (map,op,p,k,ib,ob,f) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for m in 1..8u8{for z in [0,128]{let i=one(0,&reg(map,op,p,31,30,29,((ll as u8)<<5)|m|z));assert_eq!(i.op,expected(k,w,ib,ob,31,30,V::Register(29),if z==0{M::Merge(m)}else{M::Zero(m)},false,f));}}}}}
#[test]fn memory_masks(){for (map,op,p,k,ib,ob,f) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for m in 1..8u8{for z in [0,128]{for bc in [false,true]{let mut b=reg(map,op,p,31,30,0,((ll as u8)<<5)|m|z|if bc{16}else{0}).to_vec();b[5]=0x78;b.push(127);let i=one(0,&b);let mem=match i.op{Op::WideArithmetic{source2:V::Memory(m),..}=>m,_=>panic!("not memory")};assert_eq!(i.op,expected(k,w,ib,ob,31,30,V::Memory(mem),if z==0{M::Merge(m)}else{M::Zero(m)},bc,f));}}}}}}
#[test]fn independent_register_fixtures(){let samples=[
[0x62,0xf2,0x6d,0x48,0x40,0xcb],[0x62,0xf2,0xed,0x48,0x40,0xcb],[0x62,0xf2,0xed,0x48,0x28,0xcb],[0x62,0xf1,0xed,0x48,0xf4,0xcb],
[0x62,0xf2,0x6d,0x48,0x39,0xcb],[0x62,0xf2,0xed,0x48,0x39,0xcb],[0x62,0xf2,0x6d,0x48,0x3b,0xcb],[0x62,0xf2,0xed,0x48,0x3b,0xcb],
[0x62,0xf2,0x6d,0x48,0x3d,0xcb],[0x62,0xf2,0xed,0x48,0x3d,0xcb],[0x62,0xf2,0x6d,0x48,0x3f,0xcb],[0x62,0xf2,0xed,0x48,0x3f,0xcb]];
for (b,(_,_,_,k,ib,ob,f)) in samples.into_iter().zip(FORMS){assert_eq!(one(0,&b).op,expected(k,W::Bits512,ib,ob,1,2,V::Register(3),M::None,false,f));}
assert_eq!(one(0,&[0x62,2,0x0d,0x87,0x40,0xfd]).op,expected(K::MultiplyLow,W::Bits128,32,32,31,30,V::Register(29),M::Zero(7),false,F::Avx512F));assert_eq!(one(0,&[0x62,2,0x8d,0x26,0x40,0xfd]).op,expected(K::MultiplyLow,W::Bits256,64,64,31,30,V::Register(29),M::Merge(6),false,F::Avx512Dq));}
#[test]fn independent_memory_fixtures(){for (b,index,w,d,a,mask,bc,disp) in [
([0x62,0x62,0x8d,0xd7,0x28,0x78,0x7f],2,W::Bits512,31,30,M::Zero(7),true,1016),
([0x62,0x61,0x8d,0x36,0xf4,0x78,0x80],3,W::Bits256,31,30,M::Merge(6),true,-1024),
([0x62,0x62,0x0d,0x97,0x39,0x78,0x7f],4,W::Bits128,31,30,M::Zero(7),true,508),
([0x62,0x62,0x8d,0x36,0x39,0x78,0x80],5,W::Bits256,31,30,M::Merge(6),true,-1024),
([0x62,0xf2,0x6d,0x48,0x3f,0x48,0x7f],10,W::Bits512,1,2,M::None,false,8128),
([0x62,0xf2,0xed,0x58,0x3f,0x48,0x7f],11,W::Bits512,1,2,M::None,true,1016)]{let (_,_,_,k,ib,ob,f)=FORMS[index];let i=one(0,&b);let m=match i.op{Op::WideArithmetic{source2:V::Memory(m),..}=>m,_=>panic!("not memory")};assert_eq!(m.displacement,disp);assert_eq!(i.op,expected(k,w,ib,ob,d,a,V::Memory(m),mask,bc,f));}}
#[test]fn reserved_fields(){for (map,op,p,_,_,_,_) in FORMS{for flag in [16,0x60,128]{reject(&reg(map,op,p,1,2,3,flag));}}reject(&reg(2,0x28,0,1,2,3,0));reject(&reg(1,0xf4,0,1,2,3,0));}
#[test]fn pc_relative_and_sib(){let b=[0x62,0xf2,0xed,0x58,0x28,0x0d,1,0,0,0];assert!(matches!(one(0x1000,&b).op,Op::WideArithmetic{source2:V::Memory(m),broadcast:true,..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));let b=[0x64,0x67,0x62,0xf2,0x6d,0x48,0x39,0x0d,1,0,0,0];assert!(matches!(one(0x1_0000_1000,&b).op,Op::WideArithmetic{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));let b=[0x62,0xb2,0xed,0x38,0x40,0x4c,0x60,0x80];assert!(matches!(one(0,&b).op,Op::WideArithmetic{source2:V::Memory(m),broadcast:true,..} if m.base==Base::Register(0)&&m.index==Some(12)&&m.scale==2&&m.displacement==-1024));}
#[test]fn truncation(){for b in [&[0x62,0xf2,0x6d,0x48,0x40,0xcb][..],&[0x62,0xf1,0xed,0x58,0xf4,0x0d,1,0,0,0]]{for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn mixed_stream(){let b=[0x62,0xf2,0x6d,0x48,0x40,0xcb,0x62,0xf2,0xed,0x48,0x40,0xcb,0x62,0xf2,0x6d,0x48,0x3c,0xcb,0x62,0xf2,0x6f,0x48,0x68,0xc3,0x90];let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(F::Avx512F),Some(F::Avx512Dq),Some(F::Avx512Bw),Some(F::Avx512Vp2intersect),None]);}
