use negrodroid_core::x86_decode::{self,Mode,Op,HalfControl as C,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn p0(map:u8,d:u8,r:u8)->u8{(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
#[test]fn comparison_register_matrix(){
 for scalar in [false,true]{for (ll,w) in WIDTHS.iter().copied().enumerate(){if scalar&&ll!=0{continue;}for d in 0..8u8{for a in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(3,d,r),((!a&15)<<3)|4|if scalar{2}else{0},((!(a>>4)&1)<<3)|((ll as u8)<<5),0xc2,0xc0|(d<<3)|(r&7),31];
 let i=one(0,&b);assert_eq!(i.op,Op::HalfCompare{scalar,width:w,destination:d,source1:a,source2:V::Register(r),predicate:31,mask:M::None,broadcast:false,control:C::Default});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:!scalar&&w!=W::Bits512}));assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));
 }}}}}
}
#[test]fn predicate_matrix(){
 for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for imm in 0..32u8{for k in 0..8u8{
 let b=[0x62,0xf3,if scalar{0x6e}else{0x6c},8|(ll<<5)|k,0xc2,0xcb,imm];
 assert!(matches!(one(0,&b).op,Op::HalfCompare{predicate,mask,..} if predicate==imm&&mask==if k==0{M::None}else{M::Merge(k)}));
 }}}}
}
#[test]fn classification_matrix(){
 for scalar in [false,true]{for (ll,w) in WIDTHS.iter().copied().enumerate(){if scalar&&ll!=0{continue;}for imm in 0..=255u8{for d in 0..8u8{for r in [0,7,8,15,16,23,24,31]{
 let b=[0x62,p0(3,d,r),0x7c,8|((ll as u8)<<5),if scalar{0x67}else{0x66},0xc0|(d<<3)|(r&7),imm];
 assert_eq!(one(0,&b).op,Op::HalfClass{scalar,width:w,destination:d,source2:V::Register(r),classes:imm,mask:M::None,broadcast:false});
 }}}}}
}
#[test]fn flag_register_matrix(){
 for op in [0x2e,0x2f]{for a in 0..32u8{for r in 0..32u8{for sae in [false,true]{
 let b=[0x62,p0(5,a,r),0x7c,if sae{0x18}else{8},op,0xc0|((a&7)<<3)|(r&7)];
 let i=one(0,&b);assert_eq!(i.op,Op::HalfCompareFlags{unordered:op==0x2e,source1:a,source2:V::Register(r),control:if sae{C::Sae}else{C::Default}});assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test]fn memory_tuple_matrix(){
 for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for bc in [false,true]{if scalar&&bc{continue;}for disp in 0..=255u8{
 let p2=8|(ll<<5)|if bc{0x10}else{0};
 let scale=if scalar||bc{2}else{16i64<<ll};
 let b=[0x62,0xf3,if scalar{0x6e}else{0x6c},p2,0xc2,0x48,disp,3];
 assert!(matches!(one(0,&b).op,Op::HalfCompare{source2:V::Memory(m),broadcast,..} if m.displacement==i64::from(disp as i8)*scale&&broadcast==bc));
 let b=[0x62,0xf3,0x7c,p2,if scalar{0x67}else{0x66},0x48,disp,0xff];
 assert!(matches!(one(0,&b).op,Op::HalfClass{source2:V::Memory(m),broadcast,..} if m.displacement==i64::from(disp as i8)*scale&&broadcast==bc));
 }}}}
 for op in [0x2e,0x2f]{for disp in 0..=255u8{assert!(matches!(one(0,&[0x62,0xf5,0x7c,8,op,0x48,disp]).op,Op::HalfCompareFlags{source2:V::Memory(m),..} if m.displacement==i64::from(disp as i8)*2));}}
}
#[test]fn sae_matrix(){
 for scalar in [false,true]{for d in 0..8u8{for a in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(3,d,r),((!a&15)<<3)|4|if scalar{2}else{0},((!(a>>4)&1)<<3)|0x10,0xc2,0xc0|(d<<3)|(r&7),0];
 assert!(matches!(one(0,&b).op,Op::HalfCompare{width,control:C::Sae,broadcast:false,..} if width==if scalar{W::Bits128}else{W::Bits512}));
 }}}}
}
#[test]fn assembler_comparison_fixtures(){
 for (b,scalar,w,d,a,r,p,mask,c) in [
 (&[0x62,0xf3,0x6c,0x48,0xc2,0xcb,0x1f][..],false,W::Bits512,1,2,3,31,M::None,C::Default),
 (&[0x62,0x93,0x04,0x26,0xc2,0xfe,0],false,W::Bits256,7,31,30,0,M::Merge(6),C::Default),
 (&[0x62,0xf3,0x6c,0x18,0xc2,0xcb,9],false,W::Bits512,1,2,3,9,M::None,C::Sae),
 (&[0x62,0x93,0x06,2,0xc2,0xde,7],true,W::Bits128,3,31,30,7,M::Merge(2),C::Default),
 (&[0x62,0xf3,0x6e,0x18,0xc2,0xcb,31],true,W::Bits128,1,2,3,31,M::None,C::Sae)
 ]{assert_eq!(one(0,b).op,Op::HalfCompare{scalar,width:w,destination:d,source1:a,source2:V::Register(r),predicate:p,mask,broadcast:false,control:c});}
 for (b,disp,bc) in [(&[0x62,0xf3,0x5c,0x18,0xc2,0x50,0x7f,5][..],254,true),(&[0x62,0xf3,0x6e,8,0xc2,0x60,0x80,12],-256,false)]{assert!(matches!(one(0,b).op,Op::HalfCompare{source2:V::Memory(m),broadcast,..} if m.displacement==disp&&broadcast==bc));}
}
#[test]fn assembler_class_and_flags_fixtures(){
 for (b,scalar,w,d,r,classes,mask) in [(&[0x62,0xf3,0x7c,0x48,0x66,0xcb,0xff][..],false,W::Bits512,1,3,255,M::None),(&[0x62,0x93,0x7c,0x2e,0x66,0xff,1],false,W::Bits256,7,31,1,M::Merge(6)),(&[0x62,0x93,0x7c,0x0a,0x67,0xde,0x40],true,W::Bits128,3,30,64,M::Merge(2))]{assert_eq!(one(0,b).op,Op::HalfClass{scalar,width:w,destination:d,source2:V::Register(r),classes,mask,broadcast:false});}
 for (b,disp,bc) in [(&[0x62,0xf3,0x7c,8,0x66,0x50,0x7f,4][..],2032,false),(&[0x62,0xf3,0x7c,0x58,0x66,0x50,0x7f,8],254,true),(&[0x62,0xf3,0x7c,8,0x67,0x60,0x80,0x80],-256,false)]{assert!(matches!(one(0,b).op,Op::HalfClass{source2:V::Memory(m),broadcast,..} if m.displacement==disp&&broadcast==bc));}
 for (b,u,a,r,c) in [(&[0x62,0x05,0x7c,8,0x2f,0xfe][..],false,31,30,C::Default),(&[0x62,0xf5,0x7c,0x18,0x2f,0xca],false,1,2,C::Sae),(&[0x62,0xf5,0x7c,0x18,0x2e,0xca],true,1,2,C::Sae)]{assert_eq!(one(0,b).op,Op::HalfCompareFlags{unordered:u,source1:a,source2:V::Register(r),control:c});}
 assert!(matches!(one(0,&[0x62,0xf5,0x7c,8,0x2e,0x48,0x7f]).op,Op::HalfCompareFlags{unordered:true,source2:V::Memory(m),..} if m.displacement==254));
}
#[test]fn invalid_encodings(){
 for b in [&[0x62,0xf3,0x6c,0x89,0xc2,0xcb,0][..],&[0x62,0x73,0x6c,8,0xc2,0xcb,0],&[0x62,0xe3,0x7c,8,0x66,0xcb,0],&[0x62,0xf3,0x74,8,0x66,0xcb,0],&[0x62,0xf3,0x7c,0x18,0x66,0xcb,0],&[0x62,0xf3,0x6e,0x18,0xc2,0x08,0],&[0x62,0xf3,0x6c,0x38,0xc2,0xcb,0],&[0x62,0xf3,0x68,0x18,0xc2,0xcb,1],&[0x62,0xf3,0x6c,8,0xc2,0xcb,32],&[0x62,0xf5,0x7c,9,0x2f,0xca],&[0x62,0xf5,0x74,8,0x2e,0xca]]{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
}
#[test]fn rip_immediate_and_truncation(){
 let b=[0x62,0xf3,0x6c,8,0xc2,0x0d,1,0,0,0,31];assert!(matches!(one(0x1000,&b).op,Op::HalfCompare{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100c))));
 let b2=[0x64,0x67,0x62,0xf3,0x7c,8,0x67,0x0d,1,0,0,0,255];let i=one(0x1_0000_1000,&b2);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::HalfClass{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100e))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf3,0x6c,8,0xc2,0xcb,31,0x62,0xf3,0x7c,8,0x67,0xcb,255,0x62,0xf5,0x7c,8,0x2f,0xca,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);
}
