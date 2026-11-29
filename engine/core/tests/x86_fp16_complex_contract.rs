use negrodroid_core::x86_decode::{self,Mode,Op,HalfControl as C,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const FORMS:[(u8,u8,bool,bool);4]=[(0xd6,2,false,false),(0xd6,3,false,true),(0x56,2,true,false),(0x56,3,true,true)];
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn p0(d:u8,r:u8)->u8{0xf6^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn reg(op:u8,pp:u8,d:u8,a:u8,r:u8,p2:u8)->[u8;6]{[0x62,p0(d,r),((!a&15)<<3)|4|pp,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)]}
fn unsupported(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
#[test]fn register_matrix(){
 for (op,pp,accumulate,conjugate) in FORMS{for scalar in [false,true]{for (ll,w) in WIDTHS.iter().copied().enumerate(){if scalar&&ll!=0{continue;}for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let b=reg(op+u8::from(scalar),pp,d,a,r,(ll as u8)<<5);
 if d==a||d==r{unsupported(&b);continue;}
 let i=one(0,&b);assert_eq!(i.op,Op::ComplexHalf{accumulate,conjugate,scalar,width:w,destination:d,source1:a,source2:V::Register(r),mask:M::None,broadcast:false,control:C::Default});
 assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:!scalar&&w!=W::Bits512}));
 }}}}}}
}
#[test]fn memory_tuple_matrix(){
 for (op,pp,accumulate,conjugate) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for bc in [false,true]{if scalar&&bc{continue;}for disp in 0..=255u8{
 let b=[0x62,0xf6,0x6c|pp,8|(ll<<5)|if bc{16}else{0},op+u8::from(scalar),0x48,disp];
 let scale=if scalar||bc{4}else{16i64<<ll};
 assert!(matches!(one(0,&b).op,Op::ComplexHalf{accumulate:a,conjugate:c,source2:V::Memory(m),broadcast,..} if a==accumulate&&c==conjugate&&m.displacement==i64::from(disp as i8)*scale&&broadcast==bc));
 }}}}}
}
#[test]fn mask_matrix(){
 for (op,pp,_,_) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for k in 1..8u8{for z in [0,128]{
 let b=reg(op+u8::from(scalar),pp,31,30,29,(ll<<5)|k|z);
 assert!(matches!(one(0,&b).op,Op::ComplexHalf{mask,..} if mask==if z==0{M::Merge(k)}else{M::Zero(k)}));
 }}}}}
}
#[test]fn rounding_matrix(){
 let rc=[C::NearestSae,C::DownSae,C::UpSae,C::ZeroSae];
 for (op,pp,_,_) in FORMS{for scalar in [false,true]{for (ll,c) in rc.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let b=reg(op+u8::from(scalar),pp,d,(d+1)%32,r,16|((ll as u8)<<5));
 if d==r{unsupported(&b);continue;}
 let i=one(0,&b);assert!(matches!(i.op,Op::ComplexHalf{width,control,broadcast:false,..} if control==c&&width==if scalar{W::Bits128}else{W::Bits512}));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}}
}
#[test]fn memory_destination_alias(){
 for (op,pp,_,_) in FORMS{for scalar in [false,true]{for d in 0..32u8{
 let mut b=reg(op+u8::from(scalar),pp,d,d,0,0);b[1]=p0(d,0);b[5]=(d&7)<<3;unsupported(&b);
 let a=(d+1)%32;let mut b=reg(op+u8::from(scalar),pp,d,a,0,0);b[1]=p0(d,0);b[5]=(d&7)<<3;assert!(matches!(one(0,&b).op,Op::ComplexHalf{destination,source1,source2:V::Memory(_),..} if destination==d&&source1==a));
 }}}
}
#[test]fn assembler_register_fixtures(){
 for (b,accumulate,conjugate,scalar) in [
 ([0x62,0xf6,0x6e,0x48,0xd6,0xcb],false,false,false),([0x62,0xf6,0x6f,0x48,0xd6,0xcb],false,true,false),
 ([0x62,0xf6,0x6e,8,0xd7,0xcb],false,false,true),([0x62,0xf6,0x6f,8,0xd7,0xcb],false,true,true),
 ([0x62,0xf6,0x6e,0x48,0x56,0xcb],true,false,false),([0x62,0xf6,0x6f,0x48,0x56,0xcb],true,true,false),
 ([0x62,0xf6,0x6e,8,0x57,0xcb],true,false,true),([0x62,0xf6,0x6f,8,0x57,0xcb],true,true,true)]{
 assert_eq!(one(0,&b).op,Op::ComplexHalf{accumulate,conjugate,scalar,width:if scalar{W::Bits128}else{W::Bits512},destination:1,source1:2,source2:V::Register(3),mask:M::None,broadcast:false,control:C::Default});}
 assert!(matches!(one(0,&[0x62,0x06,0x0e,0x87,0xd6,0xfd]).op,Op::ComplexHalf{destination:31,source1:30,source2:V::Register(29),mask:M::Zero(7),width:W::Bits128,..}));
 assert!(matches!(one(0,&[0x62,0x06,0x0f,0x26,0x56,0xfd]).op,Op::ComplexHalf{destination:31,source1:30,source2:V::Register(29),mask:M::Merge(6),width:W::Bits256,accumulate:true,conjugate:true,..}));
 assert!(matches!(one(0,&[0x62,0xf6,0x6e,0x48,0xd6,0xca]).op,Op::ComplexHalf{source1:2,source2:V::Register(2),..}));
}
#[test]fn assembler_memory_fixtures(){
 for (b,disp,bc,mask) in [
 ([0x62,0xf6,0x6e,0xdf,0xd6,0x48,0x7f],508,true,M::Zero(7)),([0x62,0xf6,0x6f,0x0a,0xd7,0x48,0x80],-512,false,M::Merge(2)),
 ([0x62,0xf6,0x6e,0x48,0x56,0x48,0x7f],8128,false,M::None),([0x62,0xf6,0x6f,0x28,0xd6,0x48,0x80],-4096,false,M::None),
 ([0x62,0xf6,0x6e,8,0xd7,0x48,0x7f],508,false,M::None),([0x62,0xf6,0x6f,0x3a,0x56,0x48,0x80],-512,true,M::Merge(2))]{
 assert!(matches!(one(0,&b).op,Op::ComplexHalf{source2:V::Memory(m),broadcast,mask:k,..} if m.displacement==disp&&broadcast==bc&&k==mask));}
}
#[test]fn assembler_rounding_fixtures(){
 for (b,c) in [([0x62,0xf6,0x6e,0x18,0x56,0xcb],C::NearestSae),([0x62,0xf6,0x6f,0x78,0x57,0xcb],C::ZeroSae),([0x62,0xf6,0x6e,0x38,0xd6,0xcb],C::DownSae),([0x62,0xf6,0x6f,0x58,0xd6,0xcb],C::UpSae),([0x62,0xf6,0x6e,0x18,0xd7,0xcb],C::NearestSae),([0x62,0xf6,0x6f,0x38,0xd7,0xcb],C::DownSae),([0x62,0xf6,0x6e,0x58,0x57,0xcb],C::UpSae),([0x62,0xf6,0x6f,0x78,0x56,0xcb],C::ZeroSae)]{assert!(matches!(one(0,&b).op,Op::ComplexHalf{control,..} if control==c));}
}
#[test]fn invalid_forms(){
 for b in [[0x62,0xf6,0x76,8,0xd7,0xcb],[0x62,0xf6,0x6e,8,0xd7,0xc9],[0x62,0xf6,0x6e,0x18,0xd7,0x08],[0x62,0xf6,0x6e,0x88,0xd6,0xcb],[0x62,0xf6,0x6e,0x68,0x56,0xcb],[0x62,0xf6,0x6e,0x28,0x57,0xcb],[0x62,0xf6,0xee,8,0x57,0xcb]]{unsupported(&b);}
 assert_eq!(x86_decode::decode(Mode::X86,0,&[0x62,0xf6,0x6e,8,0xd7,0xcb]).unwrap().stop,Stop::Unsupported{offset:0});
}
#[test]fn rip_truncation_and_stream(){
 let b=[0x62,0xf6,0x6e,0x48,0x56,0x0d,1,0,0,0];assert!(matches!(one(0x1000,&b).op,Op::ComplexHalf{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let b2=[0x64,0x67,0x62,0xf6,0x6f,8,0xd7,0x0d,1,0,0,0];let i=one(0x1_0000_1000,&b2);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::ComplexHalf{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf6,0x6e,0x48,0xd6,0xcb,0x62,0xf6,0x6f,8,0x57,0xcb,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);
}
