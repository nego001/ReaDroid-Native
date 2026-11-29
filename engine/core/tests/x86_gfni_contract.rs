use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,GaloisKind,GaloisEncoding,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(mode:Mode,pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(mode,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
const FORMS:[(u8,u8,GaloisKind);3]=[(2,0xcf,GaloisKind::MultiplyBytes),(3,0xce,GaloisKind::Affine),(3,0xcf,GaloisKind::AffineInverse)];
#[test] fn legacy_matrix(){
 for (map,op,kind) in FORMS{for d in 0..16u8{for r in 0..16u8{
  let mut b=vec![0x66,0x40|((d>>3)<<2)|(r>>3),0x0f,if map==2{0x38}else{0x3a},op,0xc0|((d&7)<<3)|(r&7)];
  let control=if map==3{b.push(0x63);Some(0x63)}else{None};
  let i=one(Mode::X64,0,&b);assert_eq!(i.op,Op::Galois{kind,encoding:GaloisEncoding::Legacy,width:width(0),destination:d,source1:None,source2:VectorOperand::Register(r),control,mask:WriteMask::None,broadcast:false});assert_eq!(i.crypto_feature(),Some(CpuFeature::Gfni));assert_eq!(i.avx_feature(),None);
 }}}
}
#[test] fn vex_register_matrix(){
 for ll in 0..2u8{for (map,op,kind) in FORMS{for d in 0..16u8{for a in 0..16u8{for r in 0..16u8{
  let w=if map==3{0x80}else{0};
  let mut b=vec![0xc4,(0xe0|map)^((d>>3)<<7)^((r>>3)<<5),w|((!a&15)<<3)|(ll<<2)|1,op,0xc0|((d&7)<<3)|(r&7)];
  let control=if map==3{b.push(0x63);Some(0x63)}else{None};
  let i=one(Mode::X64,0,&b);assert_eq!(i.op,Op::Galois{kind,encoding:GaloisEncoding::Vex,width:width(ll),destination:d,source1:Some(a),source2:VectorOperand::Register(r),control,mask:WriteMask::None,broadcast:false});assert_eq!(i.crypto_feature(),Some(CpuFeature::Gfni));assert_eq!(i.avx_feature(),Some(CpuFeature::Avx));
 }}}}}
}
#[test] fn evex_register_matrix(){
 for ll in 0..3u8{for (map,op,kind) in FORMS{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
  let p0=(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let w=if map==3{0x80}else{0};let mut b=vec![0x62,p0,w|((!a&15)<<3)|5,(ll<<5)|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
  let control=if map==3{b.push(0x63);Some(0x63)}else{None};
  let i=one(Mode::X64,0,&b);assert_eq!(i.op,Op::Galois{kind,encoding:GaloisEncoding::Evex,width:width(ll),destination:d,source1:Some(a),source2:VectorOperand::Register(r),control,mask:WriteMask::None,broadcast:false});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Gfni,vl:ll!=2}));
 }}}}}
}
#[test] fn mask_matrix(){
 for ll in 0..3u8{for (map,op,_) in FORMS{for k in 1..8u8{for z in [0,0x80]{
  let mut b=vec![0x62,0xf0|map,if map==3{0xed}else{0x6d},(ll<<5)|8|k|z,op,0xcb];if map==3{b.push(0x63);}
  let m=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};assert!(matches!(one(Mode::X64,0,&b).op,Op::Galois{mask,..} if mask==m));
 }}}}
}
#[test] fn all_affine_controls(){
 for op in [0xce,0xcf]{for imm in 0..=255u8{
  assert!(matches!(one(Mode::X86,0,&[0x66,0x0f,0x3a,op,0xca,imm]).op,Op::Galois{control:Some(c),..} if c==imm));
  for ll in 0..2u8{assert!(matches!(one(Mode::X86,0,&[0xc4,0xe3,0xe9|(ll<<2),op,0xcb,imm]).op,Op::Galois{control:Some(c),..} if c==imm));}
  for ll in 0..3u8{assert!(matches!(one(Mode::X64,0,&[0x62,0xf3,0xed,(ll<<5)|8,op,0xcb,imm]).op,Op::Galois{control:Some(c),..} if c==imm));}
 }}
}
#[test] fn tuple_matrix(){
 for ll in 0..3u8{for disp in 0..=255u8{for (map,op,_) in FORMS{
  let mut b=vec![0x62,0xf0|map,if map==3{0xed}else{0x6d},(ll<<5)|8,op,0x48,disp];if map==3{b.push(0x63);}
  assert!(matches!(one(Mode::X64,0,&b).op,Op::Galois{source2:VectorOperand::Memory(m),broadcast:false,..} if m.displacement==i64::from(disp as i8)*(16i64<<ll)));
  if map==3{b[3]|=0x10;assert!(matches!(one(Mode::X64,0,&b).op,Op::Galois{source2:VectorOperand::Memory(m),broadcast:true,..} if m.displacement==i64::from(disp as i8)*8));}
 }}}
}
#[test] fn independent_assembler_fixtures(){
 for (b,kind,enc,ll,d,a,r,control,mask) in [
  (&[0x66,0x0f,0x38,0xcf,0xca][..],GaloisKind::MultiplyBytes,GaloisEncoding::Legacy,0,1,None,2,None,WriteMask::None),
  (&[0x66,0x0f,0x3a,0xce,0xca,0x63],GaloisKind::Affine,GaloisEncoding::Legacy,0,1,None,2,Some(0x63),WriteMask::None),
  (&[0x66,0x0f,0x3a,0xcf,0xca,0x63],GaloisKind::AffineInverse,GaloisEncoding::Legacy,0,1,None,2,Some(0x63),WriteMask::None),
  (&[0xc4,0xe2,0x69,0xcf,0xcb],GaloisKind::MultiplyBytes,GaloisEncoding::Vex,0,1,Some(2),3,None,WriteMask::None),
  (&[0xc4,0x42,0x0d,0xcf,0xfd],GaloisKind::MultiplyBytes,GaloisEncoding::Vex,1,15,Some(14),13,None,WriteMask::None),
  (&[0x62,0x02,0x0d,0xc7,0xcf,0xfd],GaloisKind::MultiplyBytes,GaloisEncoding::Evex,2,31,Some(30),29,None,WriteMask::Zero(7)),
  (&[0xc4,0xe3,0xed,0xce,0xcb,0x63],GaloisKind::Affine,GaloisEncoding::Vex,1,1,Some(2),3,Some(0x63),WriteMask::None),
  (&[0x62,0xf3,0xed,0x4a,0xcf,0xcb,0x63],GaloisKind::AffineInverse,GaloisEncoding::Evex,2,1,Some(2),3,Some(0x63),WriteMask::Merge(2))
 ]{assert_eq!(one(Mode::X64,0,b).op,Op::Galois{kind,encoding:enc,width:width(ll),destination:d,source1:a,source2:VectorOperand::Register(r),control,mask,broadcast:false});}
 for (b,d,bc) in [(&[0x62,0xf3,0xed,0x5a,0xce,0x48,1,0x63][..],8,true),(&[0x62,0xf3,0xed,0x3a,0xcf,0x48,0xff,0x63],-8,true),(&[0x62,0xf2,0x6d,0x4a,0xcf,0x48,1],64,false)]{assert!(matches!(one(Mode::X64,0,b).op,Op::Galois{source2:VectorOperand::Memory(m),broadcast,..} if m.displacement==d&&broadcast==bc));}
 let i=one(Mode::X64,0x1000,&[0x62,0xf3,0xed,0x48,0xce,0x0d,1,0,0,0,0x63]);assert!(matches!(i.op,Op::Galois{source2:VectorOperand::Memory(m),..} if m.rip_target==Some(Target::Address(0x100c))));
}
#[test] fn memory_rip_eip_segment(){
 let i=one(Mode::X64,0x1_0000_1000,&[0x64,0x67,0x62,0xf3,0xed,0x38,0xce,0x0d,1,0,0,0,0x63]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::Galois{source2:VectorOperand::Memory(m),broadcast:true,..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100e))));
 let i=one(Mode::X64,0x1000,&[0xc4,0xe3,0xe9,0xce,0x0d,1,0,0,0,0x63]);assert!(matches!(i.op,Op::Galois{source2:VectorOperand::Memory(m),..} if m.rip_target==Some(Target::Address(0x100b))));
 let i=one(Mode::X86,0,&[0x67,0x66,0x0f,0x38,0xcf,0]);assert!(matches!(i.op,Op::Galois{source2:VectorOperand::Memory(m),..} if m.base==Base::Register(3)&&m.index==Some(6)));
}
#[test] fn excluded_forms(){
 for (mode,b) in [(Mode::X64,&[0x0f,0x38,0xcf,0xc0][..]),(Mode::X64,&[0xc4,0xe2,0xe9,0xcf,0xc0]),(Mode::X64,&[0xc4,0xe3,0x69,0xce,0xc0,1]),(Mode::X64,&[0xc4,0xe2,0x68,0xcf,0xc0]),(Mode::X64,&[0x62,0xf2,0x6d,0x58,0xcf,0x00]),(Mode::X64,&[0x62,0xf3,0xed,0x58,0xce,0xc0,1]),(Mode::X64,&[0x62,0xf3,0xed,0xc8,0xce,0xc0,1]),(Mode::X64,&[0x62,0xf3,0xed,0x68,0xce,0xc0,1]),(Mode::X64,&[0x62,0xf3,0x6d,0x48,0xce,0xc0,1]),(Mode::X86,&[0x62,0xf3,0xed,0x48,0xce,0xc0,1]),(Mode::X64,&[0x64,0xc4,0xe2,0x69,0xcf,0xc0])]{let p=x86_decode::decode(mode,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncated_and_feature_stream(){
 for b in [&[0x66,0x0f,0x3a,0xce,0xca,0x63][..],&[0xc4,0xe3,0xed,0xce,0xcb,0x63],&[0x62,0xf3,0xed,0x48,0xce,0x0d,1,0,0,0,0x63]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
 let p=x86_decode::decode(Mode::X64,0,&[0x66,0x0f,0x38,0xcf,0xca,0xc4,0xe2,0x69,0xcf,0xcb,0x62,0xf3,0xed,0x28,0xce,0xcb,0x63,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);
 assert_eq!(p.instructions.iter().map(|i|i.crypto_feature()).collect::<Vec<_>>(),[Some(CpuFeature::Gfni),Some(CpuFeature::Gfni),Some(CpuFeature::Gfni),None]);
 assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[None,Some(CpuFeature::Avx),Some(CpuFeature::Avx512F),None]);
}
