use negrodroid_core::x86_decode::{self,Mode,Op,BwArithmeticKind as K,EvexExtensionKind as E,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const FORMS:[(u8,u8,K);11]=[(0xdc,8,K::SaturatingAdd{signed:false}),(0xdd,16,K::SaturatingAdd{signed:false}),(0xec,8,K::SaturatingAdd{signed:true}),(0xed,16,K::SaturatingAdd{signed:true}),(0xd8,8,K::SaturatingSub{signed:false}),(0xd9,16,K::SaturatingSub{signed:false}),(0xe8,8,K::SaturatingSub{signed:true}),(0xe9,16,K::SaturatingSub{signed:true}),(0xd5,16,K::MultiplyLow),(0xe5,16,K::MultiplyHigh{signed:true}),(0xe4,16,K::MultiplyHigh{signed:false})];
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn reg(op:u8,d:u8,a:u8,r:u8,p2:u8)->[u8;6]{[0x62,0xf1^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|5,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)]}
fn expected(kind:K,bits:u8,w:W,d:u8,a:u8,r:u8,mask:M)->Op{Op::EvexExtension{kind:E::BwArithmetic(kind),width:w,lane_bits:bits,destination:d,source1:a,source2:V::Register(r),mask,feature:CpuFeature::Avx512Bw}}
#[test]fn register_matrix(){
 for (op,bits,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let i=one(0,&reg(op,d,a,r,(ll as u8)<<5));assert_eq!(i.op,expected(kind,bits,w,d,a,r,M::None));
 assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Bw));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Bw,vl:ll!=2}));
 }}}}}
}
#[test]fn memory_tuple_matrix(){
 for (op,bits,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for disp in 0..=255u8{
 let b=[0x62,0xf1,0x6d,8|((ll as u8)<<5),op,0x48,disp];
 assert!(matches!(one(0,&b).op,Op::EvexExtension{kind:E::BwArithmetic(k),width,lane_bits,source2:V::Memory(m),..} if k==kind&&width==w&&lane_bits==bits&&m.displacement==i64::from(disp as i8)*(16i64<<ll)));
 }}}
}
#[test]fn mask_matrix(){
 for (op,bits,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for k in 1..8u8{for z in [0,128]{
 assert_eq!(one(0,&reg(op,31,30,29,((ll as u8)<<5)|k|z)).op,expected(kind,bits,w,31,30,29,if z==0{M::Merge(k)}else{M::Zero(k)}));
 }}}}
}
#[test]fn assembler_register_fixtures(){
 // Independently assembled GNU as 2.44 and disassembled with objdump.
 let fixtures:[([u8;6],u8,K);11]=[([0x62,0xf1,0x6d,0x48,0xdc,0xcb],8,K::SaturatingAdd{signed:false}),([0x62,0xf1,0x6d,0x48,0xdd,0xcb],16,K::SaturatingAdd{signed:false}),([0x62,0xf1,0x6d,0x48,0xec,0xcb],8,K::SaturatingAdd{signed:true}),([0x62,0xf1,0x6d,0x48,0xed,0xcb],16,K::SaturatingAdd{signed:true}),([0x62,0xf1,0x6d,0x48,0xd8,0xcb],8,K::SaturatingSub{signed:false}),([0x62,0xf1,0x6d,0x48,0xd9,0xcb],16,K::SaturatingSub{signed:false}),([0x62,0xf1,0x6d,0x48,0xe8,0xcb],8,K::SaturatingSub{signed:true}),([0x62,0xf1,0x6d,0x48,0xe9,0xcb],16,K::SaturatingSub{signed:true}),([0x62,0xf1,0x6d,0x48,0xd5,0xcb],16,K::MultiplyLow),([0x62,0xf1,0x6d,0x48,0xe5,0xcb],16,K::MultiplyHigh{signed:true}),([0x62,0xf1,0x6d,0x48,0xe4,0xcb],16,K::MultiplyHigh{signed:false})];
 for (b,bits,k) in fixtures{assert_eq!(one(0,&b).op,expected(k,bits,W::Bits512,1,2,3,M::None));}
}
#[test]fn assembler_mask_fixtures(){
 for (b,k,bits,w,m) in [
 ([0x62,0x01,0x0d,0x87,0xdc,0xfd],K::SaturatingAdd{signed:false},8,W::Bits128,M::Zero(7)),
 ([0x62,0x01,0x0d,0x26,0xe9,0xfd],K::SaturatingSub{signed:true},16,W::Bits256,M::Merge(6)),
 ([0x62,0x01,0x0d,0xc7,0xe4,0xfd],K::MultiplyHigh{signed:false},16,W::Bits512,M::Zero(7))]{
 assert_eq!(one(0,&b).op,expected(k,bits,w,31,30,29,m));}
}
#[test]fn assembler_memory_fixtures(){
 for (b,k,bits,w,disp,mask) in [
 ([0x62,0xf1,0x6d,0x48,0xdd,0x48,0x7f],K::SaturatingAdd{signed:false},16,W::Bits512,8128,M::None),
 ([0x62,0xf1,0x6d,0x29,0xe8,0x48,0x80],K::SaturatingSub{signed:true},8,W::Bits256,-4096,M::Merge(1)),
 ([0x62,0xf1,0x6d,0x09,0xd5,0x48,0x7f],K::MultiplyLow,16,W::Bits128,2032,M::Merge(1))]{
 assert!(matches!(one(0,&b).op,Op::EvexExtension{kind:E::BwArithmetic(kk),width,lane_bits,source2:V::Memory(m),mask:mm,..} if kk==k&&width==w&&lane_bits==bits&&m.displacement==disp&&mm==mask));}
}
#[test]fn invalid_broadcast_and_control(){
 for (op,_,_) in FORMS{for ll in 0..3u8{
 reject(&reg(op,1,2,3,(ll<<5)|16));reject(&[0x62,0xf1,0x6d,0x18|(ll<<5),op,0x48,0]);
 }
 reject(&reg(op,1,2,3,0x80));reject(&reg(op,1,2,3,0x60));
 }
}
#[test]fn canonical_prefix_guards(){
 for (op,_,_) in FORMS{for p1 in [0x6c,0x6e,0x6f,0xed]{reject(&[0x62,0xf1,p1,0x48,op,0xcb]);}}
}
#[test]fn rip_sib_and_truncation(){
 let b=[0x62,0xf1,0x6d,0x48,0xdd,0x0d,1,0,0,0];
 assert!(matches!(one(0x1000,&b).op,Op::EvexExtension{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let b=[0x64,0x67,0x62,0xf1,0x6d,0x48,0xe5,0x0d,1,0,0,0];
 let i=one(0x1_0000_1000,&b);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::EvexExtension{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 assert!(matches!(one(0,&[0x62,0xb1,0x6d,0x28,0xd5,0x4c,0x60,0x80]).op,Op::EvexExtension{source2:V::Memory(m),..} if m.base==Base::Register(0)&&m.index==Some(12)&&m.scale==2&&m.displacement==-4096));
 assert!(matches!(one(0,&[0x62,0xf1,0x6d,0x48,0xdd,0x88,1,0,0,0]).op,Op::EvexExtension{source2:V::Memory(m),..} if m.displacement==1));
}
#[test]fn stream_feature_separation(){
 let b=[0x62,0xf1,0x6d,0x48,0xdd,0xcb,0x62,0xf1,0x6d,0x48,0xfd,0xcb,0x62,0xf5,0x6c,0x48,0x58,0xcb,0x90];
 let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);
 assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::Avx512Bw),Some(CpuFeature::Avx512Bw),Some(CpuFeature::Avx512Fp16),None]);
 assert!(matches!(p.instructions[0].op,Op::EvexExtension{kind:E::BwArithmetic(K::SaturatingAdd{signed:false}),..}));
 assert!(matches!(p.instructions[1].op,Op::EvexExtension{kind:E::Integer(_),..}));
}
