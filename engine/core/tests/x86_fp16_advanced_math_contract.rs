use negrodroid_core::x86_decode::{self,Mode,Op,HalfMathKind as K,HalfControl as C,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const FORMS:[(u8,u8,u8,K);5]=[(6,1,0x42,K::GetExponent),(3,0,0x26,K::GetMantissa),(6,1,0x4c,K::Reciprocal),(6,1,0x4e,K::ReciprocalSqrt),(6,1,0x2c,K::Scale)];
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn p0(map:u8,d:u8,r:u8)->u8{(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn bytes(map:u8,pp:u8,op:u8,kind:K,d:u8,a:u8,r:u8,p2:u8)->Vec<u8>{let mut b=vec![0x62,p0(map,d,r),((!a&15)<<3)|4|pp,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];if kind==K::GetMantissa{b.push(15);}b}
#[test]fn packed_register_matrix(){
 for (map,pp,op,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let n=if kind==K::Scale{32}else{1};for a in 0..n{
 let b=bytes(map,pp,op,kind,d,a,r,(ll as u8)<<5);let i=one(0,&b);
 assert_eq!(i.op,Op::HalfMath{kind,scalar:false,width:w,destination:d,source1:if kind==K::Scale{Some(a)}else{None},source2:V::Register(r),immediate:if kind==K::GetMantissa{Some(15)}else{None},mask:M::None,broadcast:false,control:C::Default});
 assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:w!=W::Bits512}));
 }}}}}
}
#[test]fn scalar_register_matrix(){
 for (map,pp,op,kind) in FORMS{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let b=bytes(map,pp,op+1,kind,d,a,r,0);let i=one(0,&b);
 assert_eq!(i.op,Op::HalfMath{kind,scalar:true,width:W::Bits128,destination:d,source1:Some(a),source2:V::Register(r),immediate:if kind==K::GetMantissa{Some(15)}else{None},mask:M::None,broadcast:false,control:C::Default});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test]fn memory_tuple_matrix(){
 for (map,pp,op,kind) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for bc in [false,true]{if scalar&&bc{continue;}for disp in 0..=255u8{
 let mut b=vec![0x62,0xf0|map,if scalar||kind==K::Scale{0x6c|pp}else{0x7c|pp},8|(ll<<5)|if bc{16}else{0},op+u8::from(scalar),0x48,disp];
 if kind==K::GetMantissa{b.push(7);}
 let scale=if scalar||bc{2}else{16i64<<ll};
 assert!(matches!(one(0,&b).op,Op::HalfMath{source2:V::Memory(m),broadcast,..} if m.displacement==i64::from(disp as i8)*scale&&broadcast==bc));
 }}}}}
}
#[test]fn mask_matrix(){
 for (map,pp,op,kind) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for k in 1..8u8{for z in [0,128]{
 let b=bytes(map,pp,op+u8::from(scalar),kind,31,if scalar||kind==K::Scale{30}else{0},29,(ll<<5)|k|z);
 assert!(matches!(one(0,&b).op,Op::HalfMath{mask,..} if mask==if z==0{M::Merge(k)}else{M::Zero(k)}));
 }}}}}
}
#[test]fn mantissa_immediate_matrix(){
 for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for imm in 0..16u8{for d in 0..32u8{for r in 0..32u8{
 let mut b=bytes(3,0,0x26+u8::from(scalar),K::GetMantissa,d,if scalar{31}else{0},r,ll<<5);b[6]=imm;
 assert!(matches!(one(0,&b).op,Op::HalfMath{immediate:Some(v),..} if v==imm));
 }}}}}
}
#[test]fn sae_matrix(){
 for (map,pp,op,kind) in FORMS{if !matches!(kind,K::GetExponent|K::GetMantissa){continue;}for scalar in [false,true]{for d in 0..32u8{for r in 0..32u8{
 let b=bytes(map,pp,op+u8::from(scalar),kind,d,if scalar{31}else{0},r,16);
 assert!(matches!(one(0,&b).op,Op::HalfMath{width,control:C::Sae,broadcast:false,..} if width==if scalar{W::Bits128}else{W::Bits512}));
 }}}}
}
#[test]fn assembler_register_fixtures(){
 let cases:[(&[u8],K,bool);10]=[
 (&[0x62,0xf6,0x7d,0x48,0x42,0xcb],K::GetExponent,false),(&[0x62,0xf6,0x6d,8,0x43,0xcb],K::GetExponent,true),
 (&[0x62,0xf3,0x7c,0x48,0x26,0xcb,15],K::GetMantissa,false),(&[0x62,0xf3,0x6c,8,0x27,0xcb,15],K::GetMantissa,true),
 (&[0x62,0xf6,0x7d,0x48,0x4c,0xcb],K::Reciprocal,false),(&[0x62,0xf6,0x6d,8,0x4d,0xcb],K::Reciprocal,true),
 (&[0x62,0xf6,0x7d,0x48,0x4e,0xcb],K::ReciprocalSqrt,false),(&[0x62,0xf6,0x6d,8,0x4f,0xcb],K::ReciprocalSqrt,true),
 (&[0x62,0xf6,0x6d,0x48,0x2c,0xcb],K::Scale,false),(&[0x62,0xf6,0x6d,8,0x2d,0xcb],K::Scale,true)];
 for (b,kind,scalar) in cases{assert_eq!(one(0,b).op,Op::HalfMath{kind,scalar,width:if scalar{W::Bits128}else{W::Bits512},destination:1,source1:if scalar||kind==K::Scale{Some(2)}else{None},source2:V::Register(3),immediate:if kind==K::GetMantissa{Some(15)}else{None},mask:M::None,broadcast:false,control:C::Default});}
}
#[test]fn assembler_control_and_memory(){
 for b in [&[0x62,0xf6,0x7d,0x18,0x42,0xcb][..],&[0x62,0xf6,0x6d,0x18,0x43,0xcb],&[0x62,0xf3,0x7c,0x18,0x26,0xcb,15],&[0x62,0xf3,0x6c,0x18,0x27,0xcb,15]]{assert!(matches!(one(0,b).op,Op::HalfMath{control:C::Sae,..}));}
 for b in [&[0x62,0xf6,0x7d,0xdf,0x42,0x48,0x7f][..],&[0x62,0xf6,0x7d,0xdf,0x4c,0x48,0x7f],&[0x62,0xf6,0x7d,0xdf,0x4e,0x48,0x7f],&[0x62,0xf6,0x6d,0xdf,0x2c,0x48,0x7f]]{assert!(matches!(one(0,b).op,Op::HalfMath{mask:M::Zero(7),broadcast:true,source2:V::Memory(m),..} if m.displacement==254));}
}
#[test]fn rejected_forms(){
 for b in [&[0x62,0xf6,0x75,8,0x42,0xcb][..],&[0x62,0xf6,0x7d,0x18,0x4c,0xcb],&[0x62,0xf6,0x6d,0x18,0x4f,0xcb],&[0x62,0xf6,0x6d,0x18,0x2d,0x08],&[0x62,0xf6,0x7d,0x38,0x42,0xcb],&[0x62,0xf3,0x7c,8,0x26,0xcb,16],&[0x62,0xf6,0x7d,0x88,0x42,0xcb],&[0x62,0xf6,0x7d,0x68,0x42,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test]fn rip_truncation_and_stream(){
 let b=[0x62,0xf3,0x7c,8,0x26,0x0d,1,0,0,0,15];assert!(matches!(one(0x1000,&b).op,Op::HalfMath{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100c))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let b2=[0x64,0x67,0x62,0xf3,0x6c,8,0x27,0x0d,1,0,0,0,15];let i=one(0x1_0000_1000,&b2);assert_eq!(i.address_width,32);assert!(matches!(i.op,Op::HalfMath{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100e))));
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf6,0x7d,0x48,0x42,0xcb,0x62,0xf3,0x7c,0x48,0x26,0xcb,15,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);
}

#[test]fn scale_rounding_matrix(){
 let modes=[C::NearestSae,C::DownSae,C::UpSae,C::ZeroSae];
 for scalar in [false,true]{for (ll,c) in modes.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let b=bytes(6,1,0x2c+u8::from(scalar),K::Scale,d,31,r,16|((ll as u8)<<5));
 let i=one(0,&b);assert!(matches!(i.op,Op::HalfMath{kind:K::Scale,width,control,broadcast:false,..} if control==c&&width==if scalar{W::Bits128}else{W::Bits512}));
 assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
 for (b,c) in [([0x62,0xf6,0x6d,0x18,0x2c,0xcb],C::NearestSae),([0x62,0xf6,0x6d,0x38,0x2c,0xcb],C::DownSae),([0x62,0xf6,0x6d,0x58,0x2d,0xcb],C::UpSae),([0x62,0xf6,0x6d,0x78,0x2c,0xcb],C::ZeroSae),([0x62,0xf6,0x6d,0x18,0x2d,0xcb],C::NearestSae)]{assert!(matches!(one(0,&b).op,Op::HalfMath{control,..} if control==c));}
}
