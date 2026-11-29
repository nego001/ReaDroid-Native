use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,SseKind,HalfControl,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
const FORMS:[(u8,SseKind);7]=[(0x51,SseKind::Sqrt),(0x58,SseKind::Add),(0x59,SseKind::Mul),(0x5c,SseKind::Sub),(0x5d,SseKind::Min),(0x5e,SseKind::Div),(0x5f,SseKind::Max)];
const RC:[HalfControl;4]=[HalfControl::NearestSae,HalfControl::DownSae,HalfControl::UpSae,HalfControl::ZeroSae];
#[test] fn scalar_register_matrix(){
 for (op,kind) in FORMS{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
  let p0=0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,((!a&15)<<3)|6,((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
  let i=one(0,&b);assert_eq!(i.op,Op::ControlledHalf{kind,scalar:true,width:VectorWidth::Bits128,destination:d,source1:Some(a),source2:VectorOperand::Register(r),mask:WriteMask::None,control:HalfControl::Default});
  assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test] fn rounding_register_matrix(){
 for scalar in [false,true]{for (op,kind) in FORMS{for (ll,control) in RC.iter().copied().enumerate(){
  if matches!(kind,SseKind::Min|SseKind::Max){continue;}
  for d in 0..32u8{for r in 0..32u8{
   let a=if !scalar&&kind==SseKind::Sqrt{0}else{30};
   let p0=0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
   let b=[0x62,p0,((!a&15)<<3)|4|if scalar{2}else{0},((ll as u8)<<5)|16|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
   let i=one(0,&b);assert_eq!(i.op,Op::ControlledHalf{kind,scalar,width:if scalar{VectorWidth::Bits128}else{VectorWidth::Bits512},destination:d,source1:if !scalar&&kind==SseKind::Sqrt{None}else{Some(a)},source2:VectorOperand::Register(r),mask:WriteMask::None,control});
   assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
  }}
 }}}
}
#[test] fn sae_matrix(){
 for scalar in [false,true]{for (op,kind) in [(0x5d,SseKind::Min),(0x5f,SseKind::Max)]{for d in 0..32u8{for r in 0..32u8{
  let p0=0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,0x6c|if scalar{2}else{0},0x18,op,0xc0|((d&7)<<3)|(r&7)];
  assert_eq!(one(0,&b).op,Op::ControlledHalf{kind,scalar,width:if scalar{VectorWidth::Bits128}else{VectorWidth::Bits512},destination:d,source1:Some(2),source2:VectorOperand::Register(r),mask:WriteMask::None,control:HalfControl::Sae});
 }}}}
}
#[test] fn scalar_tuple_matrix(){
 for (op,kind) in FORMS{for disp in 0..=255u8{
  let b=[0x62,0xf5,0x6e,0x08,op,0x48,disp];
  assert!(matches!(one(0,&b).op,Op::ControlledHalf{kind:k,scalar:true,source2:VectorOperand::Memory(m),control:HalfControl::Default,..} if k==kind&&m.base==Base::Register(0)&&m.displacement==i64::from(disp as i8)*2));
 }}
}
#[test] fn mask_matrix(){
 for scalar in [false,true]{for (op,kind) in FORMS{for k in 1..8u8{for z in [0,0x80]{
  let a=if !scalar&&kind==SseKind::Sqrt{0}else{2};
  let b=[0x62,0xf5,((!a&15)<<3)|4|if scalar{2}else{0},0x18|k|z,op,0xcb];
  let expected=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
  assert!(matches!(one(0,&b).op,Op::ControlledHalf{mask,..} if mask==expected));
 }}}}
}
#[test] fn assembler_scalar_fixtures(){
 for (b,kind,d,a,r,mask,control) in [
 (&[0x62,0xf5,0x6e,0x08,0x58,0xcb][..],SseKind::Add,1,2,3,WriteMask::None,HalfControl::Default),
 (&[0x62,0x05,0x0e,0x87,0x5c,0xfd],SseKind::Sub,31,30,29,WriteMask::Zero(7),HalfControl::Default),
 (&[0x62,0xf5,0x6e,0x78,0x5e,0xcb],SseKind::Div,1,2,3,WriteMask::None,HalfControl::ZeroSae),
 (&[0x62,0xf5,0x6e,0x38,0x51,0xcb],SseKind::Sqrt,1,2,3,WriteMask::None,HalfControl::DownSae),
 (&[0x62,0xf5,0x6e,0x18,0x5d,0xcb],SseKind::Min,1,2,3,WriteMask::None,HalfControl::Sae),
 (&[0x62,0xf5,0x6e,0x18,0x5f,0xcb],SseKind::Max,1,2,3,WriteMask::None,HalfControl::Sae)
 ]{assert_eq!(one(0,b).op,Op::ControlledHalf{kind,scalar:true,width:VectorWidth::Bits128,destination:d,source1:Some(a),source2:VectorOperand::Register(r),mask,control});}
 assert!(matches!(one(0,&[0x62,0xf5,0x6e,0x08,0x59,0x48,0x7f]).op,Op::ControlledHalf{kind:SseKind::Mul,scalar:true,source2:VectorOperand::Memory(m),..} if m.displacement==254));
}
#[test] fn assembler_packed_fixtures(){
 for (ll,control) in RC.iter().copied().enumerate(){assert_eq!(one(0,&[0x62,0xf5,0x6c,0x18|((ll as u8)<<5),0x58,0xcb]).op,Op::ControlledHalf{kind:SseKind::Add,scalar:false,width:VectorWidth::Bits512,destination:1,source1:Some(2),source2:VectorOperand::Register(3),mask:WriteMask::None,control});}
 for (op,kind) in [(0x5d,SseKind::Min),(0x5f,SseKind::Max)]{assert!(matches!(one(0,&[0x62,0xf5,0x6c,0x18,op,0xcb]).op,Op::ControlledHalf{kind:k,scalar:false,control:HalfControl::Sae,..} if k==kind));}
 assert_eq!(one(0,&[0x62,0xf5,0x7c,0x78,0x51,0xcb]).op,Op::ControlledHalf{kind:SseKind::Sqrt,scalar:false,width:VectorWidth::Bits512,destination:1,source1:None,source2:VectorOperand::Register(3),mask:WriteMask::None,control:HalfControl::ZeroSae});
}
#[test] fn memory_targets(){
 let i=one(0x1000,&[0x62,0xf5,0x6e,0x08,0x58,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::ControlledHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0x6e,0x08,0x58,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::ControlledHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf5,0x6e,0x08,0x58,0x88,1,0,0,0]).op,Op::ControlledHalf{source2:VectorOperand::Memory(m),..} if m.displacement==1));
}
#[test] fn excluded_aliases_and_reserved(){
 for b in [&[0x62,0xf5,0x6e,0x18,0x58,0x00][..],&[0x62,0xf5,0x6e,0x28,0x58,0xcb],&[0x62,0xf5,0x6e,0x38,0x5d,0xcb],&[0x62,0xf5,0x6c,0x78,0x5f,0xcb],&[0x62,0xf5,0x6c,0x78,0x51,0xcb],&[0x62,0xf5,0x6e,0x98,0x58,0xcb],&[0x62,0xf5,0xee,0x08,0x58,0xcb],&[0x62,0xf5,0x6f,0x08,0x58,0xcb],&[0x62,0xf5,0x6c,0x68,0x58,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncation_and_feature_stream(){
 for b in [&[0x62,0xf5,0x6e,0x08,0x58,0x0d,1,0,0,0][..],&[0x62,0xf5,0x6c,0x78,0x58,0xcb]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf5,0x6c,0x08,0x58,0xcb,0x62,0xf5,0x6e,0x08,0x58,0xcb,0x62,0xf5,0x6c,0x78,0x58,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx512_requirements().map(|r|r.vl)).collect::<Vec<_>>(),[Some(true),Some(false),Some(false),None]);
}
