use negrodroid_core::x86_decode::{self,Mode,Op,ConversionOperand,HalfIntegerKind,HalfControl,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
const TO:[(u8,bool);2]=[(0x2a,true),(0x7b,false)];
const FROM:[(u8,bool,HalfIntegerKind);4]=[(0x2d,true,HalfIntegerKind::HalfToInteger),(0x79,false,HalfIntegerKind::HalfToInteger),(0x2c,true,HalfIntegerKind::HalfToIntegerTruncate),(0x78,false,HalfIntegerKind::HalfToIntegerTruncate)];
const RC:[HalfControl;4]=[HalfControl::NearestSae,HalfControl::DownSae,HalfControl::UpSae,HalfControl::ZeroSae];
fn p0(d:u8,r:u8)->u8{0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn w(bits:u8)->u8{if bits==64{128}else{0}}
#[test] fn integer_to_half_register_matrix(){
 for bits in [32,64]{for (op,signed) in TO{for d in 0..32u8{for a in 0..32u8{for r in 0..16u8{
 let b=[0x62,p0(d,r),w(bits)|((!a&15)<<3)|6,(!(a>>4)&1)<<3,op,0xc0|((d&7)<<3)|(r&7)];
 let i=one(0,&b);assert_eq!(i.op,Op::HalfInteger{kind:HalfIntegerKind::IntegerToHalf,signed,width:bits,destination:ConversionOperand::Xmm(d),source1:Some(a),source2:ConversionOperand::Gpr(r),control:HalfControl::Default});assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}}
}
#[test] fn half_to_integer_register_matrix(){
 for bits in [32,64]{for (op,signed,kind) in FROM{for d in 0..16u8{for r in 0..32u8{
 let b=[0x62,p0(d,r),w(bits)|0x7e,8,op,0xc0|((d&7)<<3)|(r&7)];
 assert_eq!(one(0,&b).op,Op::HalfInteger{kind,signed,width:bits,destination:ConversionOperand::Gpr(d),source1:None,source2:ConversionOperand::Xmm(r),control:HalfControl::Default});
 }}}}
}
#[test] fn memory_tuple_matrix(){
 for bits in [32,64]{for disp in 0..=255u8{
 for (op,signed) in TO{let b=[0x62,0xf5,w(bits)|0x6e,8,op,0x48,disp];assert!(matches!(one(0,&b).op,Op::HalfInteger{signed:s,width,source1:Some(2),source2:ConversionOperand::Memory(m),..} if s==signed&&width==bits&&m.displacement==i64::from(disp as i8)*i64::from(bits)/8));}
 for (op,signed,kind) in FROM{let b=[0x62,0xf5,w(bits)|0x7e,8,op,0x40,disp];assert!(matches!(one(0,&b).op,Op::HalfInteger{kind:k,signed:s,width,source2:ConversionOperand::Memory(m),..} if k==kind&&s==signed&&width==bits&&m.displacement==i64::from(disp as i8)*2));}
 }}
}
#[test] fn rounding_register_matrix(){
 for bits in [32,64]{for (ll,control) in RC.iter().copied().enumerate(){for d in 0..16u8{for r in 0..16u8{
 for (op,_) in TO{let b=[0x62,p0(d+16,r),w(bits)|0x6e,0x18|((ll as u8)<<5),op,0xc0|((d&7)<<3)|(r&7)];assert!(matches!(one(0,&b).op,Op::HalfInteger{control:c,destination:ConversionOperand::Xmm(x),..} if c==control&&x==d+16));}
 for op in [0x2d,0x79]{let b=[0x62,p0(d,r+16),w(bits)|0x7e,0x18|((ll as u8)<<5),op,0xc0|((d&7)<<3)|(r&7)];assert!(matches!(one(0,&b).op,Op::HalfInteger{control:c,source2:ConversionOperand::Xmm(x),..} if c==control&&x==r+16));}
 }}}}
}
#[test] fn truncate_sae_matrix(){
 for bits in [32,64]{for op in [0x2c,0x78]{for d in 0..16u8{for r in 0..32u8{
 let b=[0x62,p0(d,r),w(bits)|0x7e,0x18,op,0xc0|((d&7)<<3)|(r&7)];
 assert!(matches!(one(0,&b).op,Op::HalfInteger{kind:HalfIntegerKind::HalfToIntegerTruncate,control:HalfControl::Sae,..}));
 }}}}
}
#[test] fn assembler_integer_to_half_fixtures(){
 for (b,signed,bits,d,a,r,control) in [
 (&[0x62,0xf5,0x6e,8,0x2a,0xc8][..],true,32,1,2,0,HalfControl::Default),
 (&[0x62,0x45,0x8e,0,0x2a,0xff],true,64,31,30,15,HalfControl::Default),
 (&[0x62,0xf5,0x6e,8,0x7b,0xc8],false,32,1,2,0,HalfControl::Default),
 (&[0x62,0x45,0x8e,0,0x7b,0xff],false,64,31,30,15,HalfControl::Default),
 (&[0x62,0xf5,0x6e,0x78,0x2a,0xc8],true,32,1,2,0,HalfControl::ZeroSae)
 ]{assert_eq!(one(0,b).op,Op::HalfInteger{kind:HalfIntegerKind::IntegerToHalf,signed,width:bits,destination:ConversionOperand::Xmm(d),source1:Some(a),source2:ConversionOperand::Gpr(r),control});}
 for (b,d) in [(&[0x62,0xf5,0x6e,8,0x2a,0x48,0x7f][..],508),(&[0x62,0xf5,0xee,8,0x7b,0x48,0x7f],1016)]{assert!(matches!(one(0,b).op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.displacement==d));}
}
#[test] fn assembler_half_to_integer_fixtures(){
 for (b,kind,signed,bits,d,r,control) in [
 (&[0x62,0xf5,0x7e,8,0x2d,0xc3][..],HalfIntegerKind::HalfToInteger,true,32,0,3,HalfControl::Default),
 (&[0x62,0x15,0xfe,8,0x2d,0xff],HalfIntegerKind::HalfToInteger,true,64,15,31,HalfControl::Default),
 (&[0x62,0xf5,0x7e,8,0x79,0xc3],HalfIntegerKind::HalfToInteger,false,32,0,3,HalfControl::Default),
 (&[0x62,0xf5,0x7e,8,0x2c,0xc3],HalfIntegerKind::HalfToIntegerTruncate,true,32,0,3,HalfControl::Default),
 (&[0x62,0x15,0xfe,8,0x78,0xff],HalfIntegerKind::HalfToIntegerTruncate,false,64,15,31,HalfControl::Default),
 (&[0x62,0x15,0xfe,0x38,0x2d,0xff],HalfIntegerKind::HalfToInteger,true,64,15,31,HalfControl::DownSae),
 (&[0x62,0x15,0xfe,0x18,0x2c,0xff],HalfIntegerKind::HalfToIntegerTruncate,true,64,15,31,HalfControl::Sae)
 ]{assert_eq!(one(0,b).op,Op::HalfInteger{kind,signed,width:bits,destination:ConversionOperand::Gpr(d),source1:None,source2:ConversionOperand::Xmm(r),control});}
 for (b,d) in [(&[0x62,0xf5,0x7e,8,0x2d,0x40,0x7f][..],254),(&[0x62,0x75,0xfe,8,0x78,0x78,0x80],-256)]{assert!(matches!(one(0,b).op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.displacement==d));}
}
#[test] fn memory_targets(){
 assert!(matches!(one(0x1000,&[0x62,0xf5,0x6e,8,0x2a,0x0d,1,0,0,0]).op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0xfe,8,0x78,0x05,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf5,0xee,8,0x2a,0x88,1,0,0,0]).op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.displacement==1));
 // X' remains meaningful for a memory SIB index, not a GPR source.
 assert!(matches!(one(0,&[0x62,0xb5,0xee,8,0x2a,0x0c,0x20]).op,Op::HalfInteger{source2:ConversionOperand::Memory(m),..} if m.index==Some(12)));
}
#[test] fn rejected_forms(){
 for b in [&[0x62,0xf5,0x6e,9,0x2a,0xc8][..],&[0x62,0xf5,0x7e,0x89,0x2d,0xc3],&[0x62,0xb5,0x6e,8,0x2a,0xc8],&[0x62,0xe5,0x7e,8,0x2d,0xc3],&[0x62,0xf5,0x6e,8,0x2d,0xc3],&[0x62,0xf5,0x7e,0,0x78,0xc3],&[0x62,0xf5,0x6e,0x18,0x2a,0x08],&[0x62,0xf5,0x7e,0x18,0x2c,0x00],&[0x62,0xf5,0x7e,0x38,0x2c,0xc3],&[0x62,0xf5,0x6e,0x28,0x2a,0xc8],&[0x64,0x62,0xf5,0x6e,8,0x2a,0xc8]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
 let p=x86_decode::decode(Mode::X86,0,&[0x62,0xf5,0x6e,8,0x2a,0xc8]).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0});
}
#[test] fn truncation_and_feature_stream(){
 for b in [&[0x62,0xf5,0x6e,8,0x2a,0x0d,1,0,0,0][..],&[0x62,0x15,0xfe,0x18,0x2c,0xff]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf5,0x6e,8,0x2a,0xc8,0x62,0xf5,0x7e,8,0x79,0xc3,0x62,0x15,0xfe,0x18,0x2c,0xff,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::Avx512Fp16),Some(CpuFeature::Avx512Fp16),Some(CpuFeature::Avx512Fp16),None]);
}
