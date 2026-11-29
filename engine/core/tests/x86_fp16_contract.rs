use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,SseKind,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
const BINARY:[(u8,SseKind);6]=[(0x58,SseKind::Add),(0x59,SseKind::Mul),(0x5c,SseKind::Sub),(0x5d,SseKind::Min),(0x5e,SseKind::Div),(0x5f,SseKind::Max)];
#[test] fn ternary_register_matrix(){
 for ll in 0..3u8{for (op,kind) in BINARY{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
  let p0=0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,((!a&15)<<3)|4,(ll<<5)|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
  let i=one(0,&b);assert_eq!(i.op,Op::PackedHalf{kind,width:width(ll),destination:d,source1:Some(a),source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});
  assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:ll!=2}));
 }}}}}
}
#[test] fn sqrt_register_matrix(){
 for ll in 0..3u8{for d in 0..32u8{for r in 0..32u8{
  let p0=0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,0x7c,(ll<<5)|8,0x51,0xc0|((d&7)<<3)|(r&7)];
  assert_eq!(one(0,&b).op,Op::PackedHalf{kind:SseKind::Sqrt,width:width(ll),destination:d,source1:None,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});
 }}}
}
#[test] fn mask_matrix(){
 for ll in 0..3u8{for op in [0x51,0x58,0x59,0x5c,0x5d,0x5e,0x5f]{for k in 1..8u8{for z in [0,0x80]{
  let b=[0x62,0xf5,if op==0x51{0x7c}else{0x6c},(ll<<5)|8|k|z,op,0xcb];
  let expected=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
  assert!(matches!(one(0,&b).op,Op::PackedHalf{mask,..} if mask==expected));
 }}}}
}
#[test] fn tuple_matrix(){
 for ll in 0..3u8{for op in [0x51,0x58,0x59,0x5c,0x5d,0x5e,0x5f]{for disp in 0..=255u8{for bc in [false,true]{
  let b=[0x62,0xf5,if op==0x51{0x7c}else{0x6c},(ll<<5)|8|if bc{16}else{0},op,0x48,disp];
  assert!(matches!(one(0,&b).op,Op::PackedHalf{source2:VectorOperand::Memory(m),broadcast,..} if broadcast==bc&&m.displacement==i64::from(disp as i8)*if bc{2}else{16i64<<ll}));
 }}}}
}
#[test] fn assembler_register_fixtures(){
 for (b,kind,ll,d,a,r,mask) in [
  (&[0x62,0x05,0x0c,0xc7,0x58,0xfd][..],SseKind::Add,2,31,Some(30),29,WriteMask::Zero(7)),
  (&[0x62,0xf5,0x6c,0x08,0x58,0xcb],SseKind::Add,0,1,Some(2),3,WriteMask::None),
  (&[0x62,0xf5,0x6c,0x2a,0x5c,0xcb],SseKind::Sub,1,1,Some(2),3,WriteMask::Merge(2)),
  (&[0x62,0x05,0x7c,0xcf,0x51,0xfd],SseKind::Sqrt,2,31,None,29,WriteMask::Zero(7)),
  (&[0x62,0xf5,0x7c,0x08,0x51,0xcb],SseKind::Sqrt,0,1,None,3,WriteMask::None)
 ]{assert_eq!(one(0,b).op,Op::PackedHalf{kind,width:width(ll),destination:d,source1:a,source2:VectorOperand::Register(r),mask,broadcast:false});}
}
#[test] fn assembler_memory_fixtures(){
 for (b,kind,ll,a,disp,bc,mask) in [
  (&[0x62,0xf5,0x6c,0x5a,0x59,0x48,0x7f][..],SseKind::Mul,2,Some(2),254,true,WriteMask::Merge(2)),
  (&[0x62,0xf5,0x6c,0x3a,0x5e,0x48,0x80],SseKind::Div,1,Some(2),-256,true,WriteMask::Merge(2)),
  (&[0x62,0xf5,0x6c,0x8a,0x5d,0x48,0x7f],SseKind::Min,0,Some(2),2032,false,WriteMask::Zero(2)),
  (&[0x62,0xf5,0x6c,0x48,0x5f,0x48,0x80],SseKind::Max,2,Some(2),-8192,false,WriteMask::None),
  (&[0x62,0xf5,0x7c,0x3a,0x51,0x48,1],SseKind::Sqrt,1,None,2,true,WriteMask::Merge(2))
 ]{assert!(matches!(one(0,b).op,Op::PackedHalf{kind:k,width:w,destination:1,source1,source2:VectorOperand::Memory(m),mask:mm,broadcast} if k==kind&&w==width(ll)&&source1==a&&m.base==Base::Register(0)&&m.displacement==disp&&mm==mask&&broadcast==bc));}
}
#[test] fn relative_and_unscaled_disp32(){
 let i=one(0x1000,&[0x62,0xf5,0x6c,0x48,0x58,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::PackedHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0x6c,0x38,0x58,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::PackedHalf{source2:VectorOperand::Memory(m),broadcast:true,..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf5,0x6c,0x58,0x58,0x88,1,0,0,0]).op,Op::PackedHalf{source2:VectorOperand::Memory(m),broadcast:true,..} if m.displacement==1));
}
#[test] fn unsupported_forms(){
 for b in [&[0x62,0xf5,0x6c,0x38,0x5d,0xcb][..],&[0x62,0xf5,0xec,0x48,0x58,0xcb],&[0x62,0xf5,0x6d,0x48,0x58,0xcb],&[0x62,0xf5,0x6f,0x08,0x58,0xcb],&[0x62,0xf5,0x6c,0x48,0x51,0xcb],&[0x62,0xf5,0x7c,0x40,0x51,0xcb],&[0x62,0xf5,0x6c,0xc8,0x58,0xcb],&[0x62,0xf5,0x6c,0x68,0x58,0xcb],&[0x62,0xf5,0x6c,0x48,0xff,0xcb],&[0x64,0x62,0xf5,0x6c,0x48,0x58,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
 let p=x86_decode::decode(Mode::X86,0,&[0x62,0xf5,0x6c,0x08,0x58,0xcb]).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0});
}
#[test] fn truncation(){
 for b in [&[0x62,0xf5,0x6c,0x48,0x58,0x0d,1,0,0,0][..],&[0x62,0xf5,0x7c,0x3a,0x51,0x48,1],&[0x62,0x05,0x0c,0xc7,0x58,0xfd]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
}
#[test] fn map_and_feature_distinction(){
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf1,0x6c,0x48,0x58,0xcb,0x62,0xf5,0x6c,0x48,0x58,0xcb,0x62,0xf2,0x6e,0x48,0x52,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::Avx512F),Some(CpuFeature::Avx512Fp16),Some(CpuFeature::Avx512Bf16),None]);
}
