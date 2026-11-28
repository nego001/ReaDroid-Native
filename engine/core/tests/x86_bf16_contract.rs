use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,Bf16Kind,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
fn dest_width(kind:Bf16Kind,ll:u8)->VectorWidth{if kind==Bf16Kind::ConvertSingle{width(if ll==2{1}else{0})}else{width(ll)}}
const FORMS:[(u8,u8,Bf16Kind);3]=[(0x72,2,Bf16Kind::ConvertSingle),(0x72,3,Bf16Kind::ConvertPair),(0x52,2,Bf16Kind::DotProduct)];
#[test] fn ternary_register_matrix(){
 for ll in 0..3u8{for (op,pp,kind) in [FORMS[1],FORMS[2]]{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
  let p0=0xf2^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,((!a&15)<<3)|4|pp,(ll<<5)|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];
  let i=one(0,&b);assert_eq!(i.op,Op::Bf16{kind,width:width(ll),destination_width:width(ll),destination:d,source1:Some(a),source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Bf16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Bf16,vl:ll!=2}));
 }}}}}
}
#[test] fn narrowing_register_matrix(){
 for ll in 0..3u8{for d in 0..32u8{for r in 0..32u8{
  let p0=0xf2^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
  let b=[0x62,p0,0x7e,(ll<<5)|8,0x72,0xc0|((d&7)<<3)|(r&7)];
  assert_eq!(one(0,&b).op,Op::Bf16{kind:Bf16Kind::ConvertSingle,width:width(ll),destination_width:dest_width(Bf16Kind::ConvertSingle,ll),destination:d,source1:None,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false});
 }}}
}
#[test] fn mask_matrix(){
 for ll in 0..3u8{for (op,pp,kind) in FORMS{for k in 1..8u8{for z in [0,0x80]{
  let p1=if kind==Bf16Kind::ConvertSingle{0x7c|pp}else{0x6c|pp};
  let b=[0x62,0xf2,p1,(ll<<5)|8|k|z,op,0xcb];let expected=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
  assert!(matches!(one(0,&b).op,Op::Bf16{mask,..} if mask==expected));
 }}}}
}
#[test] fn tuple_matrix(){
 for ll in 0..3u8{for (op,pp,kind) in FORMS{for disp in 0..=255u8{for bc in [false,true]{
  let p1=if kind==Bf16Kind::ConvertSingle{0x7c|pp}else{0x6c|pp};
  let b=[0x62,0xf2,p1,(ll<<5)|8|if bc{16}else{0},op,0x48,disp];
  assert!(matches!(one(0,&b).op,Op::Bf16{source2:VectorOperand::Memory(m),broadcast,..} if broadcast==bc&&m.displacement==i64::from(disp as i8)*if bc{4}else{16i64<<ll}));
 }}}}
}
#[test] fn assembler_register_references(){
 for (b,kind,ll,d,a,r,mask) in [
  (&[0x62,0x02,0x0f,0xc7,0x72,0xfd][..],Bf16Kind::ConvertPair,2,31,Some(30),29,WriteMask::Zero(7)),
  (&[0x62,0xf2,0x6f,0x2a,0x72,0xcb],Bf16Kind::ConvertPair,1,1,Some(2),3,WriteMask::Merge(2)),
  (&[0x62,0xf2,0x6f,0x08,0x72,0xcb],Bf16Kind::ConvertPair,0,1,Some(2),3,WriteMask::None),
  (&[0x62,0xf2,0x7e,0xca,0x72,0xcb],Bf16Kind::ConvertSingle,2,1,None,3,WriteMask::Zero(2)),
  (&[0x62,0xf2,0x7e,0x2a,0x72,0xcb],Bf16Kind::ConvertSingle,1,1,None,3,WriteMask::Merge(2)),
  (&[0x62,0xf2,0x7e,0x08,0x72,0xcb],Bf16Kind::ConvertSingle,0,1,None,3,WriteMask::None),
  (&[0x62,0x02,0x0e,0xc7,0x52,0xfd],Bf16Kind::DotProduct,2,31,Some(30),29,WriteMask::Zero(7))
 ]{assert_eq!(one(0,b).op,Op::Bf16{kind,width:width(ll),destination_width:dest_width(kind,ll),destination:d,source1:a,source2:VectorOperand::Register(r),mask,broadcast:false});}
}
#[test] fn assembler_memory_references(){
 for (b,kind,ll,d,a,disp,bc,mask) in [
  (&[0x62,0xf2,0x7e,0x08,0x72,0x48,1][..],Bf16Kind::ConvertSingle,0,1,None,16,false,WriteMask::None),
  (&[0x62,0xf2,0x7e,0x58,0x72,0x48,1],Bf16Kind::ConvertSingle,2,1,None,4,true,WriteMask::None),
  (&[0x62,0xf2,0x6e,0x3a,0x52,0x48,0x80],Bf16Kind::DotProduct,1,1,Some(2),-512,true,WriteMask::Merge(2)),
  (&[0x62,0xf2,0x6e,0x8a,0x52,0x48,1],Bf16Kind::DotProduct,0,1,Some(2),16,false,WriteMask::Zero(2)),
  (&[0x62,0xf2,0x6f,0x5a,0x72,0x48,0x7f],Bf16Kind::ConvertPair,2,1,Some(2),508,true,WriteMask::Merge(2))
 ]{assert!(matches!(one(0,b).op,Op::Bf16{kind:k,width:w,destination_width:dw,destination,source1,source2:VectorOperand::Memory(m),mask:mm,broadcast} if k==kind&&w==width(ll)&&dw==dest_width(kind,ll)&&destination==d&&source1==a&&m.base==Base::Register(0)&&m.displacement==disp&&mm==mask&&broadcast==bc));}
}
#[test] fn relative_and_unscaled_disp32(){
 let i=one(0x1000,&[0x62,0xf2,0x7e,0x48,0x72,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::Bf16{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf2,0x6e,0x38,0x52,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::Bf16{source2:VectorOperand::Memory(m),broadcast:true,..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf2,0x7e,0x58,0x72,0x88,1,0,0,0]).op,Op::Bf16{source2:VectorOperand::Memory(m),broadcast:true,..} if m.displacement==1));
}
#[test] fn reserved_forms(){
 for b in [&[0x62,0xf2,0xfe,0x48,0x72,0xcb][..],&[0x62,0xf2,0x6e,0x48,0x72,0xcb],&[0x62,0xf2,0x7e,0x40,0x72,0xcb],&[0x62,0xf2,0x7e,0x58,0x72,0xcb],&[0x62,0xf2,0x7e,0xc8,0x72,0xcb],&[0x62,0xf2,0x7e,0x68,0x72,0xcb],&[0x62,0xf2,0x7d,0x48,0x72,0xcb],&[0x62,0xf2,0x6f,0x48,0x52,0xcb],&[0x64,0x62,0xf2,0x7e,0x48,0x72,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncation(){
 for b in [&[0x62,0xf2,0x7e,0x48,0x72,0x0d,1,0,0,0][..],&[0x62,0x02,0x0e,0xc7,0x52,0xfd]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
}
#[test] fn distinguish_vnni_bf16_feature(){
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf2,0x6d,0x48,0x52,0xcb,0x62,0xf2,0x6e,0x48,0x52,0xcb,0x62,0xf2,0x7e,0x28,0x72,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::Avx512Vnni),Some(CpuFeature::Avx512Bf16),Some(CpuFeature::Avx512Bf16),None]);assert_eq!(p.instructions[2].avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Bf16,vl:true}));
}
