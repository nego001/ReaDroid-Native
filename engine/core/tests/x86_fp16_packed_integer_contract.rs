use negrodroid_core::x86_decode::{self,Mode,Op,HalfIntegerKind as K,HalfControl as C,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const FORMS:[(u8,u8,K,bool,u8);18]=[
 (0x7d,0x7e,K::IntegerToHalf,true,16),(0x7d,0x7f,K::IntegerToHalf,false,16),
 (0x7d,0x7d,K::HalfToInteger,true,16),(0x7d,0x7c,K::HalfToInteger,false,16),
 (0x7c,0x7d,K::HalfToIntegerTruncate,true,16),(0x7c,0x7c,K::HalfToIntegerTruncate,false,16),
 (0x5b,0x7c,K::IntegerToHalf,true,32),(0x7a,0x7f,K::IntegerToHalf,false,32),
 (0x5b,0x7d,K::HalfToInteger,true,32),(0x79,0x7c,K::HalfToInteger,false,32),
 (0x5b,0x7e,K::HalfToIntegerTruncate,true,32),(0x78,0x7c,K::HalfToIntegerTruncate,false,32),
 (0x5b,0xfc,K::IntegerToHalf,true,64),(0x7a,0xff,K::IntegerToHalf,false,64),
 (0x7b,0x7d,K::HalfToInteger,true,64),(0x79,0x7d,K::HalfToInteger,false,64),
 (0x7a,0x7d,K::HalfToIntegerTruncate,true,64),(0x78,0x7d,K::HalfToIntegerTruncate,false,64),
];
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{
 let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()
}
fn p0(d:u8,r:u8)->u8{0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn widths(bits:u8,kind:K,w:W)->(W,W){
 let h=match (bits,w){(16,_)=>w,(32,W::Bits512)=>W::Bits256,_=>W::Bits128};
 if kind==K::IntegerToHalf{(h,w)}else{(w,h)}
}
#[test]fn register_matrix(){
 for (op,p1,kind,signed,bits) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(d,r),p1,8|((ll as u8)<<5),op,0xc0|((d&7)<<3)|(r&7)];
 let (dw,sw)=widths(bits,kind,w);
 let i=one(0,&b);assert_eq!(i.op,Op::PackedHalfInteger{kind,signed,lane_bits:bits,width:w,destination_width:dw,source_width:sw,destination:d,source2:V::Register(r),mask:M::None,broadcast:false,control:C::Default});
 assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:w!=W::Bits512}));
 }}}}
}
#[test]fn memory_tuple_matrix(){
 for (op,p1,kind,_,bits) in FORMS{for ll in 0..3u8{for disp in 0..=255u8{
 let full=16i64<<ll;let scale=if kind==K::IntegerToHalf{full}else{full*16/i64::from(bits)};
 let b=[0x62,0xf5,p1,8|(ll<<5),op,0x48,disp];
 assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{source2:V::Memory(m),broadcast:false,..} if m.displacement==i64::from(disp as i8)*scale));
 }}}
}
#[test]fn broadcast_tuple_matrix(){
 for (op,p1,kind,_,bits) in FORMS{for ll in 0..3u8{for disp in 0..=255u8{
 let scale=if kind==K::IntegerToHalf{i64::from(bits)/8}else{2};
 let b=[0x62,0xf5,p1,0x18|(ll<<5),op,0x48,disp];
 assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{source2:V::Memory(m),broadcast:true,control:C::Default,..} if m.displacement==i64::from(disp as i8)*scale));
 }}}
}
#[test]fn mask_matrix(){
 for (op,p1,_,_,_) in FORMS{for ll in 0..3u8{for k in 1..8u8{for z in [0,0x80]{
 let expected=if z==0{M::Merge(k)}else{M::Zero(k)};
 for rm in [0xcb,0x08]{let b=[0x62,0xf5,p1,8|(ll<<5)|k|z,op,rm];assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{mask,..} if mask==expected));}
 }}}}
}
#[test]fn rounding_matrix(){
 let rc=[C::NearestSae,C::DownSae,C::UpSae,C::ZeroSae];
 for (op,p1,kind,_,_) in FORMS{if kind==K::HalfToIntegerTruncate{continue;}for (ll,c) in rc.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(d,r),p1,0x18|((ll as u8)<<5),op,0xc0|((d&7)<<3)|(r&7)];
 assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{width:W::Bits512,control,broadcast:false,..} if control==c));
 }}}}
}
#[test]fn truncate_sae_matrix(){
 for (op,p1,kind,_,_) in FORMS{if kind!=K::HalfToIntegerTruncate{continue;}for d in 0..32u8{for r in 0..32u8{
 let b=[0x62,p0(d,r),p1,0x18,op,0xc0|((d&7)<<3)|(r&7)];
 assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{kind:K::HalfToIntegerTruncate,width:W::Bits512,control:C::Sae,..}));
 }}}
}
#[test]fn assembler_register_fixtures(){
 // GNU as 2.44 independent encodings, all 18 mnemonics.
 let fixtures=[[0x62,0xf5,0x7e,0x48,0x7d,0xcb],[0x62,0xf5,0x7f,0x48,0x7d,0xcb],[0x62,0xf5,0x7d,0x48,0x7d,0xcb],[0x62,0xf5,0x7c,0x48,0x7d,0xcb],[0x62,0xf5,0x7d,0x48,0x7c,0xcb],[0x62,0xf5,0x7c,0x48,0x7c,0xcb],[0x62,0xf5,0x7c,0x48,0x5b,0xcb],[0x62,0xf5,0x7f,0x48,0x7a,0xcb],[0x62,0xf5,0x7d,0x48,0x5b,0xcb],[0x62,0xf5,0x7c,0x48,0x79,0xcb],[0x62,0xf5,0x7e,0x48,0x5b,0xcb],[0x62,0xf5,0x7c,0x48,0x78,0xcb],[0x62,0xf5,0xfc,0x48,0x5b,0xcb],[0x62,0xf5,0xff,0x48,0x7a,0xcb],[0x62,0xf5,0x7d,0x48,0x7b,0xcb],[0x62,0xf5,0x7d,0x48,0x79,0xcb],[0x62,0xf5,0x7d,0x48,0x7a,0xcb],[0x62,0xf5,0x7d,0x48,0x78,0xcb]];
 for (b,(_,_,kind,signed,lane_bits)) in fixtures.iter().zip(FORMS){let (destination_width,source_width)=widths(lane_bits,kind,W::Bits512);assert_eq!(one(0,b).op,Op::PackedHalfInteger{kind,signed,lane_bits,width:W::Bits512,destination_width,source_width,destination:1,source2:V::Register(3),mask:M::None,broadcast:false,control:C::Default});}
}
#[test]fn assembler_control_and_broadcast(){
 for (b,disp) in [([0x62,0xf5,0x7e,0xdf,0x7d,0x48,0x7f],254),([0x62,0xf5,0x7c,0xdf,0x5b,0x48,0x7f],508),([0x62,0xf5,0xfc,0xdf,0x5b,0x48,0x7f],1016),([0x62,0xf5,0x7d,0xdf,0x78,0x48,0x7f],254)]{
 assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{mask:M::Zero(7),broadcast:true,source2:V::Memory(m),..} if m.displacement==disp));
 }
 for (b,c) in [([0x62,0xf5,0x7e,0x18,0x7d,0xcb],C::NearestSae),([0x62,0xf5,0x7d,0x18,0x7a,0xcb],C::Sae)]{assert!(matches!(one(0,&b).op,Op::PackedHalfInteger{control,..} if control==c));}
}
#[test]fn invalid_and_truncated(){
 for b in [[0x62,0xf5,0x76,8,0x7d,0xcb],[0x62,0xf5,0x7e,0,0x7d,0xcb],[0x62,0xf5,0x7e,0x88,0x7d,0xcb],[0x62,0xf5,0x7e,0x68,0x7d,0xcb],[0x62,0xf5,0x7d,0x38,0x7c,0xcb]]{let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
 let b=[0x62,0xf5,0x7e,8,0x7d,0x0d,1,0,0,0];for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 assert_eq!(x86_decode::decode(Mode::X86,0,&[0x62,0xf5,0x7e,8,0x7d,0xcb]).unwrap().stop,Stop::Unsupported{offset:0});
}
#[test]fn memory_targets_and_stream(){
 let i=one(0x1000,&[0x62,0xf5,0x7e,8,0x7d,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::PackedHalfInteger{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0x7d,8,0x78,0x05,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::PackedHalfInteger{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf5,0x7e,8,0x7d,0xcb,0x62,0xf5,0x7e,8,0x2d,0xc3,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);assert!(matches!(p.instructions[0].op,Op::PackedHalfInteger{..}));assert!(matches!(p.instructions[1].op,Op::HalfInteger{..}));
}
