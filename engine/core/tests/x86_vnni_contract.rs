use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,DotProductKind,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(mode:Mode,pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(mode,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
const FORMS:[(u8,DotProductKind,bool);4]=[(0x50,DotProductKind::UnsignedSignedBytes,false),(0x51,DotProductKind::UnsignedSignedBytes,true),(0x52,DotProductKind::SignedWords,false),(0x53,DotProductKind::SignedWords,true)];
#[test] fn vex_register_matrix(){
 for ll in 0..2u8{for (op,kind,saturating) in FORMS{for d in 0..16u8{for a in 0..16u8{for r in 0..16u8{
  let b=[0xc4,0xe2^((d>>3)<<7)^((r>>3)<<5),((!a&15)<<3)|(ll<<2)|1,op,0xc0|((d&7)<<3)|(r&7)];
  let i=one(Mode::X64,0,&b);assert_eq!(i.op,Op::DotProduct{kind,saturating,width:width(ll),evex:false,destination:d,source1:a,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});assert_eq!(i.avx_feature(),Some(CpuFeature::AvxVnni));assert_eq!(i.avx512_requirements(),None);
 }}}}}
}
#[test] fn evex_register_matrix(){
 for ll in 0..3u8{for (op,kind,saturating) in FORMS{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
  let p0=0xf2^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,((!a&15)<<3)|5,(ll<<5)|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
  let i=one(Mode::X64,0,&b);assert_eq!(i.op,Op::DotProduct{kind,saturating,width:width(ll),evex:true,destination:d,source1:a,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Vnni));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Vnni,vl:ll!=2}));
 }}}}}
}
#[test] fn mask_matrix(){
 for ll in 0..3u8{for (op,_,_) in FORMS{for k in 1..8u8{for z in [0,0x80]{
  let b=[0x62,0xf2,0x6d,(ll<<5)|8|k|z,op,0xcb];let m=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
  assert!(matches!(one(Mode::X64,0,&b).op,Op::DotProduct{mask,..} if mask==m));
 }}}}
}
#[test] fn tuple_matrix(){
 for ll in 0..3u8{for (op,_,_) in FORMS{for disp in 0..=255u8{for bc in [false,true]{
  let b=[0x62,0xf2,0x6d,(ll<<5)|8|if bc{16}else{0},op,0x48,disp];
  assert!(matches!(one(Mode::X64,0,&b).op,Op::DotProduct{source2:VectorOperand::Memory(m),broadcast,..} if broadcast==bc&&m.displacement==i64::from(disp as i8)*if bc{4}else{16i64<<ll}));
 }}}}
}
#[test] fn assembler_register_fixtures(){
 for (b,kind,saturating,ll,evex,d,a,r,mask) in [
  (&[0xc4,0xe2,0x69,0x50,0xcb][..],DotProductKind::UnsignedSignedBytes,false,0,false,1,2,3,WriteMask::None),
  (&[0xc4,0x42,0x0d,0x51,0xfd],DotProductKind::UnsignedSignedBytes,true,1,false,15,14,13,WriteMask::None),
  (&[0xc4,0xe2,0x69,0x53,0xcb],DotProductKind::SignedWords,true,0,false,1,2,3,WriteMask::None),
  (&[0x62,0x02,0x0d,0xc7,0x50,0xfd],DotProductKind::UnsignedSignedBytes,false,2,true,31,30,29,WriteMask::Zero(7)),
  (&[0x62,0x02,0x0d,0x23,0x53,0xfd],DotProductKind::SignedWords,true,1,true,31,30,29,WriteMask::Merge(3))
 ]{assert_eq!(one(Mode::X64,0,b).op,Op::DotProduct{kind,saturating,width:width(ll),evex,destination:d,source1:a,source2:VectorOperand::Register(r),mask,broadcast:false});}
}
#[test] fn assembler_memory_fixtures(){
 for (b,kind,saturating,ll,evex,disp,bc,mask) in [
  (&[0xc4,0xe2,0x6d,0x52,0x48,0x20][..],DotProductKind::SignedWords,false,1,false,32,false,WriteMask::None),
  (&[0x62,0xf2,0x6d,0x5a,0x51,0x48,0x7f],DotProductKind::UnsignedSignedBytes,true,2,true,508,true,WriteMask::Merge(2)),
  (&[0x62,0xf2,0x6d,0x3a,0x52,0x48,0x80],DotProductKind::SignedWords,false,1,true,-512,true,WriteMask::Merge(2)),
  (&[0x62,0xf2,0x6d,0x8a,0x53,0x48,1],DotProductKind::SignedWords,true,0,true,16,false,WriteMask::Zero(2)),
  (&[0x62,0xf2,0x6d,0x48,0x52,0x48,0x80],DotProductKind::SignedWords,false,2,true,-8192,false,WriteMask::None),
  (&[0x62,0xf2,0x6d,0x58,0x51,0x88,0,2,0,0],DotProductKind::UnsignedSignedBytes,true,2,true,512,true,WriteMask::None)
 ]{assert!(matches!(one(Mode::X64,0,b).op,Op::DotProduct{kind:k,saturating:s,width:w,evex:e,destination:1,source1:2,source2:VectorOperand::Memory(m),mask:mm,broadcast} if k==kind&&s==saturating&&w==width(ll)&&e==evex&&m.base==Base::Register(0)&&m.displacement==disp&&mm==mask&&broadcast==bc));}
}
#[test] fn pc_relative_and_address_modes(){
 let i=one(Mode::X64,0x1000,&[0x62,0xf2,0x6d,0x48,0x50,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::DotProduct{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(Mode::X64,0x1_0000_1000,&[0x64,0x67,0x62,0xf2,0x6d,0x38,0x52,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::DotProduct{source2:VectorOperand::Memory(m),broadcast:true,..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 let i=one(Mode::X86,0,&[0x67,0xc4,0xe2,0x69,0x50,0x08]);assert!(matches!(i.op,Op::DotProduct{source2:VectorOperand::Memory(m),..} if m.base==Base::Register(3)&&m.index==Some(6)));
}
#[test] fn reserved_forms(){
 for (mode,b) in [(Mode::X64,&[0xc4,0xe2,0xe9,0x50,0xc0][..]),(Mode::X64,&[0xc4,0xe2,0x68,0x50,0xc0]),(Mode::X64,&[0xc4,0xe3,0x69,0x50,0xc0]),(Mode::X64,&[0x62,0xf2,0xed,0x48,0x50,0xc0]),(Mode::X64,&[0x62,0xf2,0x6c,0x48,0x50,0xc0]),(Mode::X64,&[0x62,0xf2,0x6d,0x58,0x50,0xc0]),(Mode::X64,&[0x62,0xf2,0x6d,0xc8,0x50,0xc0]),(Mode::X64,&[0x62,0xf2,0x6d,0x68,0x50,0xc0]),(Mode::X86,&[0x62,0xf2,0x6d,0x48,0x50,0xc0]),(Mode::X64,&[0x64,0xc4,0xe2,0x69,0x50,0xc0]),(Mode::X64,&[0xf0,0xc4,0xe2,0x69,0x50,0x00])]{let p=x86_decode::decode(mode,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncated_boundaries(){
 for b in [&[0xc4,0xe2,0x6d,0x52,0x48,0x20][..],&[0x62,0xf2,0x6d,0x58,0x51,0x88,0,2,0,0],&[0x62,0x02,0x0d,0xc7,0x50,0xfd]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
}
#[test] fn mixed_stream_features(){
 let p=x86_decode::decode(Mode::X64,0,&[0xc4,0xe2,0x69,0x50,0xcb,0x62,0xf2,0x6d,0x28,0x52,0xcb,0x62,0xf2,0x6d,0x48,0x53,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::AvxVnni),Some(CpuFeature::Avx512Vnni),Some(CpuFeature::Avx512Vnni),None]);assert_eq!(p.instructions[1].avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Vnni,vl:true}));assert_eq!(p.instructions[2].avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Vnni,vl:false}));
}
