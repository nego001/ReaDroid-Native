use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,HalfConvertKind,HalfControl,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
const SC:[(u8,u8,u8,HalfConvertKind,i64);4]=[(6,0x13,0,HalfConvertKind::HalfToSingle,2),(5,0x1d,0,HalfConvertKind::SingleToHalf,4),(5,0x5a,2,HalfConvertKind::HalfToDouble,2),(5,0x5a,0x83,HalfConvertKind::DoubleToHalf,8)];
const PD:[(u8,HalfConvertKind);2]=[(0,HalfConvertKind::HalfToDouble),(0x81,HalfConvertKind::DoubleToHalf)];
fn p0(map:u8,d:u8,r:u8)->u8{(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
#[test] fn scalar_register_matrix(){
 for (map,op,pp,kind,_) in SC{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(map,d,r),((!a&15)<<3)|4|pp,(!(a>>4)&1)<<3,op,0xc0|((d&7)<<3)|(r&7)];
 let i=one(0,&b);assert_eq!(i.op,Op::ScalarConvertHalf{kind,destination:d,source1:a,source2:VectorOperand::Register(r),mask:WriteMask::None,control:HalfControl::Default});assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test] fn packed_double_register_matrix(){
 for (pp,kind) in PD{for ll in 0..3u8{for d in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(5,d,r),0x7c|pp,(ll<<5)|8,0x5a,0xc0|((d&7)<<3)|(r&7)];
 let (dw,sw)=if pp==0{(width(ll),width(0))}else{(width(0),width(ll))};
 let i=one(0,&b);assert_eq!(i.op,Op::ConvertHalf{kind,width:width(ll),destination_width:dw,source_width:sw,destination:d,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false,control:HalfControl::Default});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:ll!=2}));
 }}}}
}
#[test] fn scalar_tuple_matrix(){
 for (map,op,pp,kind,scale) in SC{for disp in 0..=255u8{
 let b=[0x62,0xf0|map,0x6c|pp,8,op,0x48,disp];assert!(matches!(one(0,&b).op,Op::ScalarConvertHalf{kind:k,source1:2,source2:VectorOperand::Memory(m),..} if k==kind&&m.displacement==i64::from(disp as i8)*scale));
 }}
}
#[test] fn double_tuple_matrix(){
 for (pp,kind) in PD{for ll in 0..3u8{for disp in 0..=255u8{for bc in [false,true]{
 let scale=if pp==0{if bc{2}else{4i64<<ll}}else if bc{8}else{16i64<<ll};
 let b=[0x62,0xf5,0x7c|pp,(ll<<5)|8|if bc{16}else{0},0x5a,0x48,disp];
 assert!(matches!(one(0,&b).op,Op::ConvertHalf{kind:k,source2:VectorOperand::Memory(m),broadcast,..} if k==kind&&broadcast==bc&&m.displacement==i64::from(disp as i8)*scale));
 }}}}
}
#[test] fn scalar_controls_and_masks(){
 for (map,op,pp,kind,_) in SC{for k in 1..8u8{for z in [0,128]{
 let mask=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
 let widening=matches!(kind,HalfConvertKind::HalfToSingle|HalfConvertKind::HalfToDouble);
 for ll in 0..if widening{1}else{4}{
 let c=if widening{HalfControl::Sae}else{[HalfControl::NearestSae,HalfControl::DownSae,HalfControl::UpSae,HalfControl::ZeroSae][ll as usize]};
 let b=[0x62,0xf0|map,0x6c|pp,(ll<<5)|0x18|k|z,op,0xcb];assert!(matches!(one(0,&b).op,Op::ScalarConvertHalf{mask:m,control,..} if m==mask&&control==c));
 }
 }}}}
#[test] fn assembler_scalar_fixtures(){
 for (b,kind,control) in [
 (&[0x62,0xf6,0x6c,0x08,0x13,0xcb][..],HalfConvertKind::HalfToSingle,HalfControl::Default),
 (&[0x62,0xf5,0x6c,0x08,0x1d,0xcb],HalfConvertKind::SingleToHalf,HalfControl::Default),
 (&[0x62,0xf5,0x6e,0x08,0x5a,0xcb],HalfConvertKind::HalfToDouble,HalfControl::Default),
 (&[0x62,0xf5,0xef,0x08,0x5a,0xcb],HalfConvertKind::DoubleToHalf,HalfControl::Default),
 (&[0x62,0xf6,0x6c,0x18,0x13,0xcb],HalfConvertKind::HalfToSingle,HalfControl::Sae),
 (&[0x62,0xf5,0x6e,0x18,0x5a,0xcb],HalfConvertKind::HalfToDouble,HalfControl::Sae),
 (&[0x62,0xf5,0x6c,0x78,0x1d,0xcb],HalfConvertKind::SingleToHalf,HalfControl::ZeroSae),
 (&[0x62,0xf5,0xef,0x38,0x5a,0xcb],HalfConvertKind::DoubleToHalf,HalfControl::DownSae)
 ]{assert_eq!(one(0,b).op,Op::ScalarConvertHalf{kind,destination:1,source1:2,source2:VectorOperand::Register(3),mask:WriteMask::None,control});}
 assert!(matches!(one(0,&[0x62,0x66,0x0c,0x87,0x13,0x78,0x7f]).op,Op::ScalarConvertHalf{destination:31,source1:30,mask:WriteMask::Zero(7),source2:VectorOperand::Memory(m),..} if m.displacement==254));
 for (b,d) in [(&[0x62,0xf5,0x6c,0x08,0x1d,0x48,0x7f][..],508),(&[0x62,0xf5,0x6e,0x08,0x5a,0x48,0x80],-256),(&[0x62,0xf5,0xef,0x08,0x5a,0x48,0x7f],1016)]{assert!(matches!(one(0,b).op,Op::ScalarConvertHalf{source2:VectorOperand::Memory(m),..} if m.displacement==d));}
}
#[test] fn assembler_double_fixtures(){
 for (b,kind,control) in [
 (&[0x62,0xf5,0x7c,0x48,0x5a,0xca][..],HalfConvertKind::HalfToDouble,HalfControl::Default),
 (&[0x62,0xf5,0xfd,0x48,0x5a,0xca],HalfConvertKind::DoubleToHalf,HalfControl::Default),
 (&[0x62,0xf5,0x7c,0x18,0x5a,0xca],HalfConvertKind::HalfToDouble,HalfControl::Sae),
 (&[0x62,0xf5,0xfd,0x58,0x5a,0xca],HalfConvertKind::DoubleToHalf,HalfControl::UpSae)
 ]{let (dw,sw)=if kind==HalfConvertKind::HalfToDouble{(width(2),width(0))}else{(width(0),width(2))};assert_eq!(one(0,b).op,Op::ConvertHalf{kind,width:width(2),destination_width:dw,source_width:sw,destination:1,source2:VectorOperand::Register(2),mask:WriteMask::None,broadcast:false,control});}
 for (b,d,bc) in [(&[0x62,0xf5,0x7c,0x48,0x5a,0x48,0x7f][..],2032,false),(&[0x62,0xf5,0xfd,0x48,0x5a,0x48,0x7f],8128,false),(&[0x62,0xf5,0x7c,0x58,0x5a,0x48,0x7f],254,true),(&[0x62,0xf5,0xfd,0x58,0x5a,0x48,0x7f],1016,true)]{assert!(matches!(one(0,b).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),broadcast,..} if m.displacement==d&&broadcast==bc));}
}
#[test] fn relative_and_unscaled_displacement(){
 assert!(matches!(one(0x1000,&[0x62,0xf5,0xef,8,0x5a,0x0d,1,0,0,0]).op,Op::ScalarConvertHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0xfd,0x58,0x5a,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::ConvertHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf5,0x7c,0x48,0x5a,0x88,1,0,0,0]).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),..} if m.displacement==1));
}
#[test] fn rejected_forms(){
 for b in [&[0x62,0xf5,0x6f,8,0x5a,0xcb][..],&[0x62,0xf5,0xee,8,0x5a,0xcb],&[0x62,0xf5,0xef,0x18,0x5a,0x00],&[0x62,0xf5,0xef,0x28,0x5a,0xcb],&[0x62,0xf5,0x6e,0x38,0x5a,0xcb],&[0x62,0xf5,0x6c,0x48,0x5a,0xca],&[0x62,0xf5,0xfd,0x40,0x5a,0xca],&[0x62,0xf5,0x7c,0x38,0x5a,0xca],&[0x62,0xf5,0x7c,0xc8,0x5a,0xca],&[0x64,0x62,0xf5,0xef,8,0x5a,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncation_and_feature_stream(){
 for b in [&[0x62,0xf5,0xef,8,0x5a,0x0d,1,0,0,0][..],&[0x62,0xf5,0xfd,0x58,0x5a,0xca]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf5,0xef,8,0x5a,0xcb,0x62,0xf5,0x7c,0x28,0x5a,0xca,0x62,0xf5,0xfd,0x48,0x5a,0xca,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx512_requirements().map(|r|r.vl)).collect::<Vec<_>>(),[Some(false),Some(true),Some(false),None]);
}
