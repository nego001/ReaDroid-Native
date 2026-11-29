use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand,VectorWidth,HalfConvertKind,HalfControl,FmaKind,FmaOrder,WriteMask,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn width(ll:u8)->VectorWidth{match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512}}
fn half(ll:u8)->VectorWidth{width(if ll==2{1}else{0})}
const CONV:[(u8,u8,HalfConvertKind);2]=[(6,0x13,HalfConvertKind::HalfToSingle),(5,0x1d,HalfConvertKind::SingleToHalf)];
const RC:[HalfControl;4]=[HalfControl::NearestSae,HalfControl::DownSae,HalfControl::UpSae,HalfControl::ZeroSae];
const ORDERS:[(u8,FmaOrder);3]=[(0x90,FmaOrder::Order132),(0xa0,FmaOrder::Order213),(0xb0,FmaOrder::Order231)];
const FORMS:[(u8,FmaKind,bool);10]=[(6,FmaKind::AddSub,false),(7,FmaKind::SubAdd,false),(8,FmaKind::Add,false),(9,FmaKind::Add,true),(10,FmaKind::Sub,false),(11,FmaKind::Sub,true),(12,FmaKind::NegAdd,false),(13,FmaKind::NegAdd,true),(14,FmaKind::NegSub,false),(15,FmaKind::NegSub,true)];
#[test] fn conversion_register_matrix(){
 for ll in 0..3u8{for (map,op,kind) in CONV{for d in 0..32u8{for r in 0..32u8{
 let p0=(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
 let b=[0x62,p0,0x7d,(ll<<5)|8,op,0xc0|((d&7)<<3)|(r&7)];
 let (dw,sw)=if map==6{(width(ll),half(ll))}else{(half(ll),width(ll))};
 let i=one(0,&b);assert_eq!(i.op,Op::ConvertHalf{kind,width:width(ll),destination_width:dw,source_width:sw,destination:d,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false,control:HalfControl::Default});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:ll!=2}));
 }}}}
}
#[test] fn fused_register_matrix(){
 for (high,order) in ORDERS{for (low,kind,scalar) in FORMS{for ll in 0..if scalar{1}else{3} {for d in 0..32u8{for r in 0..32u8{for a in [0u8,7,15,16,23,31]{
 let p0=0xf6^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
 let b=[0x62,p0,((!a&15)<<3)|5,(ll<<5)|((!(a>>4)&1)<<3),high|low,0xc0|((d&7)<<3)|(r&7)];
 let i=one(0,&b);assert_eq!(i.op,Op::FusedHalf{kind,order,scalar,width:width(ll),destination:d,source1:a,source2:VectorOperand::Register(r),mask:WriteMask::None,broadcast:false,control:HalfControl::Default});assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:!scalar&&ll!=2}));
 }}}}}}
}
#[test] fn conversion_tuple_matrix(){
 for ll in 0..3u8{for (map,op,_) in CONV{for disp in 0..=255u8{for bc in [false,true]{
 let b=[0x62,0xf0|map,0x7d,(ll<<5)|8|if bc{16}else{0},op,0x48,disp];let scale=if map==6{if bc{2}else{8i64<<ll}}else if bc{4}else{16i64<<ll};
 assert!(matches!(one(0,&b).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),broadcast,..} if broadcast==bc&&m.displacement==i64::from(disp as i8)*scale));
 }}}}
}
#[test] fn fused_tuple_matrix(){
 for (low,_,scalar) in FORMS{for ll in 0..if scalar{1}else{3}{for disp in 0..=255u8{for bc in [false,true]{if scalar&&bc{continue;}
 let b=[0x62,0xf6,0x6d,(ll<<5)|8|if bc{16}else{0},0x90|low,0x48,disp];
 assert!(matches!(one(0,&b).op,Op::FusedHalf{source2:VectorOperand::Memory(m),broadcast,..} if broadcast==bc&&m.displacement==i64::from(disp as i8)*if scalar||bc{2}else{16i64<<ll}));
 }}}}
}
#[test] fn control_and_masks(){
 for (ll,control) in RC.iter().copied().enumerate(){for k in 1..8u8{for z in [0,0x80]{
 let p2=0x18|((ll as u8)<<5)|k|z;let expected=if z==0{WriteMask::Merge(k)}else{WriteMask::Zero(k)};
 assert!(matches!(one(0,&[0x62,0xf5,0x7d,p2,0x1d,0xca]).op,Op::ConvertHalf{width:VectorWidth::Bits512,control:c,mask,..} if c==control&&mask==expected));
 for op in [0x98,0x99]{assert!(matches!(one(0,&[0x62,0xf6,0x6d,p2,op,0xcb]).op,Op::FusedHalf{control:c,mask,..} if c==control&&mask==expected));}
 }}}
 assert!(matches!(one(0,&[0x62,0xf6,0x7d,0x18,0x13,0xca]).op,Op::ConvertHalf{control:HalfControl::Sae,width:VectorWidth::Bits512,..}));
}
#[test] fn assembler_conversion_fixtures(){
 for (map,op,kind) in CONV{for ll in 0..3u8{
 let b=[0x62,0xf0|map,0x7d,(ll<<5)|8,op,0xca];
 let (dw,sw)=if map==6{(width(ll),half(ll))}else{(half(ll),width(ll))};
 assert_eq!(one(0,&b).op,Op::ConvertHalf{kind,width:width(ll),destination_width:dw,source_width:sw,destination:1,source2:VectorOperand::Register(2),mask:WriteMask::None,broadcast:false,control:HalfControl::Default});
 }}
 for (b,disp,bc) in [(&[0x62,0xf6,0x7d,0x58,0x13,0x48,0x7f][..],254,true),(&[0x62,0xf5,0x7d,0x58,0x1d,0x48,0x7f],508,true),(&[0x62,0xf6,0x7d,0x08,0x13,0x48,0x7f],1016,false),(&[0x62,0xf6,0x7d,0x28,0x13,0x48,0x7f],2032,false),(&[0x62,0xf6,0x7d,0x48,0x13,0x48,0x7f],4064,false),(&[0x62,0xf5,0x7d,0x08,0x1d,0x48,0x7f],2032,false),(&[0x62,0xf5,0x7d,0x48,0x1d,0x48,0x7f],8128,false)]{assert!(matches!(one(0,b).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),broadcast,..} if m.displacement==disp&&broadcast==bc));}
 assert!(matches!(one(0,&[0x62,0xf5,0x7d,0x78,0x1d,0xca]).op,Op::ConvertHalf{control:HalfControl::ZeroSae,..}));
}
#[test] fn assembler_fused_fixtures(){
 for (b,kind,order,scalar,ll,d,a,r,mask,control) in [
 (&[0x62,0x06,0x0d,0xc7,0x98,0xfd][..],FmaKind::Add,FmaOrder::Order132,false,2,31,30,29,WriteMask::Zero(7),HalfControl::Default),
 (&[0x62,0xf6,0x6d,0x08,0xa9,0xcb],FmaKind::Add,FmaOrder::Order213,true,0,1,2,3,WriteMask::None,HalfControl::Default),
 (&[0x62,0xf6,0x6d,0x28,0xb8,0xcb],FmaKind::Add,FmaOrder::Order231,false,1,1,2,3,WriteMask::None,HalfControl::Default),
 (&[0x62,0xf6,0x6d,0x08,0x96,0xcb],FmaKind::AddSub,FmaOrder::Order132,false,0,1,2,3,WriteMask::None,HalfControl::Default),
 (&[0x62,0xf6,0x6d,0x48,0xa7,0xcb],FmaKind::SubAdd,FmaOrder::Order213,false,2,1,2,3,WriteMask::None,HalfControl::Default),
 (&[0x62,0x06,0x0d,0x00,0xbf,0xfd],FmaKind::NegSub,FmaOrder::Order231,true,0,31,30,29,WriteMask::None,HalfControl::Default),
 (&[0x62,0xf6,0x6d,0x78,0x98,0xcb],FmaKind::Add,FmaOrder::Order132,false,2,1,2,3,WriteMask::None,HalfControl::ZeroSae),
 (&[0x62,0xf6,0x6d,0x18,0x99,0xcb],FmaKind::Add,FmaOrder::Order132,true,0,1,2,3,WriteMask::None,HalfControl::NearestSae)
 ]{assert_eq!(one(0,b).op,Op::FusedHalf{kind,order,scalar,width:width(ll),destination:d,source1:a,source2:VectorOperand::Register(r),mask,broadcast:false,control});}
 for (b,scalar,bc) in [(&[0x62,0xf6,0x6d,0x58,0x98,0x48,0x7f][..],false,true),(&[0x62,0xf6,0x6d,0x08,0x99,0x48,0x7f],true,false)]{assert!(matches!(one(0,b).op,Op::FusedHalf{scalar:s,broadcast,source2:VectorOperand::Memory(m),..} if s==scalar&&broadcast==bc&&m.displacement==254));}
}
#[test] fn memory_targets(){
 assert!(matches!(one(0x1000,&[0x62,0xf6,0x7d,0x48,0x13,0x0d,1,0,0,0]).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf6,0x6d,0x38,0x98,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(matches!(i.op,Op::FusedHalf{source2:VectorOperand::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xf6,0x7d,0x58,0x13,0x88,1,0,0,0]).op,Op::ConvertHalf{source2:VectorOperand::Memory(m),..} if m.displacement==1));
}
#[test] fn excluded_forms(){
 for b in [&[0x62,0xf6,0xfd,0x48,0x13,0xca][..],&[0x62,0xf6,0x6d,0x48,0x13,0xca],&[0x62,0xf6,0x7d,0x40,0x13,0xca],&[0x62,0xf6,0x7d,0x38,0x13,0xca],&[0x62,0xf6,0x6d,0x18,0x99,0x00],&[0x62,0xf6,0x6d,0x28,0x99,0xcb],&[0x62,0xf6,0x6c,0x48,0x98,0xcb],&[0x62,0xf6,0xed,0x48,0x98,0xcb],&[0x62,0xf6,0x6d,0xc8,0x98,0xcb],&[0x62,0xf6,0x6d,0x68,0x98,0xcb],&[0x64,0x62,0xf6,0x6d,0x08,0x98,0xcb]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test] fn truncation_and_features(){
 for b in [&[0x62,0xf6,0x7d,0x48,0x13,0x0d,1,0,0,0][..],&[0x62,0xf6,0x6d,0x78,0x98,0xcb]]{for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf6,0x7d,0x28,0x13,0xca,0x62,0xf6,0x6d,0x08,0x99,0xcb,0x62,0xf6,0x6d,0x78,0x98,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx512_requirements().map(|r|r.vl)).collect::<Vec<_>>(),[Some(true),Some(false),Some(false),None]);
}
