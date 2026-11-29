use negrodroid_core::x86_decode::{self,Mode,Op,HalfMathKind as K,HalfControl as C,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const FORMS:[(u8,u8,K);2]=[(0x56,0x57,K::Reduce),(0x08,0x0a,K::RoundScale)];
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn p0(d:u8,r:u8)->u8{0xf3^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn reg(op:u8,d:u8,a:u8,r:u8,p2:u8,imm:u8)->[u8;7]{[0x62,p0(d,r),((!a&15)<<3)|4,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7),imm]}
#[test]fn packed_register_matrix(){
 for (op,_,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let b=reg(op,d,0,r,(ll as u8)<<5,0x75);let i=one(0,&b);
 assert_eq!(i.op,Op::HalfMath{kind,scalar:false,width:w,destination:d,source1:None,source2:V::Register(r),immediate:Some(0x75),mask:M::None,broadcast:false,control:C::Default});
 assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:w!=W::Bits512}));
 }}}}
}
#[test]fn scalar_register_matrix(){
 for (_,op,kind) in FORMS{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let b=reg(op,d,a,r,0,0x75);let i=one(0,&b);
 assert_eq!(i.op,Op::HalfMath{kind,scalar:true,width:W::Bits128,destination:d,source1:Some(a),source2:V::Register(r),immediate:Some(0x75),mask:M::None,broadcast:false,control:C::Default});
 assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test]fn immediate_matrix(){
 for (p,s,kind) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for imm in 0..=255u8{for d in 0..32u8{
 let b=reg(if scalar{s}else{p},d,if scalar{31}else{0},31-d,ll<<5,imm);
 assert!(matches!(one(0,&b).op,Op::HalfMath{kind:k,immediate:Some(v),..} if k==kind&&v==imm));
 }}}}}
}
#[test]fn memory_tuple_matrix(){
 for (p,s,kind) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for bc in [false,true]{if scalar&&bc{continue;}for disp in 0..=255u8{
 let b=[0x62,0xf3,if scalar{0x6c}else{0x7c},8|(ll<<5)|if bc{16}else{0},if scalar{s}else{p},0x48,disp,0xff];
 let scale=if scalar||bc{2}else{16i64<<ll};
 assert!(matches!(one(0,&b).op,Op::HalfMath{kind:k,source2:V::Memory(m),broadcast,immediate:Some(0xff),..} if k==kind&&m.displacement==i64::from(disp as i8)*scale&&broadcast==bc));
 }}}}}
}
#[test]fn mask_matrix(){
 for (p,s,_) in FORMS{for scalar in [false,true]{for ll in 0..3u8{if scalar&&ll!=0{continue;}for k in 1..8u8{for z in [0,128]{
 let b=reg(if scalar{s}else{p},31,if scalar{30}else{0},29,(ll<<5)|k|z,0x84);
 assert!(matches!(one(0,&b).op,Op::HalfMath{mask,..} if mask==if z==0{M::Merge(k)}else{M::Zero(k)}));
 }}}}}
}
#[test]fn sae_matrix(){
 for (p,s,kind) in FORMS{for scalar in [false,true]{for d in 0..32u8{for r in 0..32u8{
 let b=reg(if scalar{s}else{p},d,if scalar{31}else{0},r,16,0x75);let i=one(0,&b);
 assert!(matches!(i.op,Op::HalfMath{kind:k,width,control:C::Sae,broadcast:false,..} if k==kind&&width==if scalar{W::Bits128}else{W::Bits512}));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));
 }}}}
}
#[test]fn assembler_register_and_sae(){
 for (b,kind,scalar,c) in [
 ([0x62,0xf3,0x7c,0x48,0x56,0xcb,0x75],K::Reduce,false,C::Default),([0x62,0xf3,0x6c,8,0x57,0xcb,0x75],K::Reduce,true,C::Default),
 ([0x62,0xf3,0x7c,0x48,8,0xcb,0x75],K::RoundScale,false,C::Default),([0x62,0xf3,0x6c,8,0x0a,0xcb,0x75],K::RoundScale,true,C::Default),
 ([0x62,0xf3,0x7c,0x18,0x56,0xcb,0x75],K::Reduce,false,C::Sae),([0x62,0xf3,0x6c,0x18,0x57,0xcb,0x75],K::Reduce,true,C::Sae),
 ([0x62,0xf3,0x7c,0x18,8,0xcb,0x75],K::RoundScale,false,C::Sae),([0x62,0xf3,0x6c,0x18,0x0a,0xcb,0x75],K::RoundScale,true,C::Sae)]{
 assert_eq!(one(0,&b).op,Op::HalfMath{kind,scalar,width:if scalar{W::Bits128}else{W::Bits512},destination:1,source1:if scalar{Some(2)}else{None},source2:V::Register(3),immediate:Some(0x75),mask:M::None,broadcast:false,control:c});}
 for (b,scalar,w,a,r) in [([0x62,0x03,0x7c,0x2e,8,0xfe,0xff],false,W::Bits256,None,30),([0x62,0x03,0x0c,6,0x0a,0xfd,0xff],true,W::Bits128,Some(30),29)]{assert_eq!(one(0,&b).op,Op::HalfMath{kind:K::RoundScale,scalar,width:w,destination:31,source1:a,source2:V::Register(r),immediate:Some(255),mask:M::Merge(6),broadcast:false,control:C::Default});}
}
#[test]fn assembler_memory(){
 for (b,disp,bc,imm,mask) in [
 ([0x62,0xf3,0x7c,0xdf,0x56,0x48,0x7f,0xff],254,true,255,M::Zero(7)),
 ([0x62,0xf3,0x6c,0x8a,0x57,0x48,0x80,0xff],-256,false,255,M::Zero(2)),
 ([0x62,0xf3,0x7c,8,0x56,0x48,0x7f,0],2032,false,0,M::None),
 ([0x62,0xf3,0x7c,0x28,0x56,0x48,0x80,0xff],-4096,false,255,M::None),
 ([0x62,0xf3,0x7c,0x48,8,0x48,0x7f,0xaa],8128,false,170,M::None),
 ([0x62,0xf3,0x7c,0x38,8,0x48,0x80,0x55],-256,true,85,M::None),
 ([0x62,0xf3,0x6c,8,0x0a,0x48,0x7f,0x84],254,false,132,M::None)]{
 assert!(matches!(one(0,&b).op,Op::HalfMath{source2:V::Memory(m),broadcast,immediate:Some(i),mask:k,..} if m.displacement==disp&&broadcast==bc&&i==imm&&k==mask));}
}
#[test]fn rejected_forms(){
 for b in [[0x62,0xf3,0x74,8,0x56,0xcb,0],[0x62,0xf3,0x7c,0,8,0xcb,0],[0x62,0xf3,0x7c,0x88,0x56,0xcb,0],[0x62,0xf3,0x7c,0x68,8,0xcb,0],[0x62,0xf3,0x6c,0x28,0x0a,0xcb,0],[0x62,0xf3,0x6c,0x18,0x57,0x08,0],[0x62,0xf3,0x7c,0x38,0x56,0xcb,0],[0x62,0xf3,0x78,0x18,0x56,0xcb,0x75],[0x62,0xf3,0x78,0x18,8,0xcb,0x75]]{let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
 assert_eq!(x86_decode::decode(Mode::X86,0,&[0x62,0xf3,0x7c,8,8,0xcb,0]).unwrap().stop,Stop::Unsupported{offset:0});
}
#[test]fn rip_truncation_and_stream(){
 let b=[0x62,0xf3,0x7c,0x48,0x56,0x0d,1,0,0,0,0x7f];assert!(matches!(one(0x1000,&b).op,Op::HalfMath{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100c))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let b2=[0x64,0x67,0x62,0xf3,0x6c,8,0x0a,0x0d,1,0,0,0,255];let i=one(0x1_0000_1000,&b2);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::HalfMath{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100e))));
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf3,0x7c,0x48,0x56,0xcb,0x75,0x62,0xf3,0x6c,8,0x0a,0xcb,255,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);
}
