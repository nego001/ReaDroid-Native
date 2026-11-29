use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand as V,ConversionOperand as O,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn p0(d:u8,r:u8)->u8{0xf5^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6)}
fn reg(op:u8,pp:u8,d:u8,a:u8,r:u8,p2:u8)->[u8;6]{[0x62,p0(d,r),((!a&15)<<3)|4|pp,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)]}
fn feature(i:&x86_decode::Instruction){assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}));}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
#[test]fn scalar_register_matrix(){
 for op in [0x10,0x11]{for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let (rd,rm)=if op==0x10{(d,r)}else{(r,d)};
 let i=one(0,&reg(op,2,rd,a,rm,0));assert_eq!(i.op,Op::MoveHalf{destination:V::Register(d),source1:Some(a),source2:V::Register(r),mask:M::None});feature(&i);
 }}}}
}
#[test]fn word_register_matrix(){
 for op in [0x6e,0x7e]{for d in 0..32u8{for r in 0..16u8{
 let i=one(0,&reg(op,1,d,0,r,0));
 let (destination,source)=if op==0x6e{(O::Xmm(d),O::Gpr(r))}else{(O::Gpr(r),O::Xmm(d))};
 assert_eq!(i.op,Op::MoveHalfWord{destination,source});feature(&i);
 }}}
}
#[test]fn displacement_matrix(){
 for op in [0x10,0x11,0x6e,0x7e]{for disp in 0..=255u8{
 let b=[0x62,0xf5,if op<0x20{0x7e}else{0x7d},8,op,0x48,disp];let i=one(0,&b);
 let m=match i.op{
 Op::MoveHalf{destination:V::Register(1),source1:None,source2:V::Memory(m),mask:M::None} if op==0x10=>m,
 Op::MoveHalf{destination:V::Memory(m),source1:None,source2:V::Register(1),mask:M::None} if op==0x11=>m,
 Op::MoveHalfWord{destination:O::Xmm(1),source:O::Memory(m)} if op==0x6e=>m,
 Op::MoveHalfWord{destination:O::Memory(m),source:O::Xmm(1)} if op==0x7e=>m,
 _=>panic!("unexpected {:?}",i.op)};
 assert_eq!(m.displacement,i64::from(disp as i8)*2);feature(&i);
 }}
}
#[test]fn mask_matrix(){
 for op in [0x10,0x11]{for k in 1..8u8{for z in [0,128]{
 let mask=if z==0{M::Merge(k)}else{M::Zero(k)};
 let (d,r)=if op==0x10{(31,29)}else{(29,31)};
 let i=one(0,&reg(op,2,d,30,r,k|z));assert_eq!(i.op,Op::MoveHalf{destination:V::Register(31),source1:Some(30),source2:V::Register(29),mask});
 let b=[0x62,0xf5,0x7e,8|k|z,op,0x48,0x7f];
 if op==0x11&&z!=0{reject(&b);}else{assert!(matches!(one(0,&b).op,Op::MoveHalf{mask:m,source1:None,..} if m==mask));}
 }}}
}
#[test]fn assembler_scalar_fixtures(){
 for (b,d,a,r,mask) in [
 ([0x62,0xf5,0x6e,8,0x10,0xcb],1,2,3,M::None),
 ([0x62,0x05,0x0e,0x87,0x10,0xfd],31,30,29,M::Zero(7)),
 ([0x62,0x05,0x0e,0x87,0x11,0xef],31,30,29,M::Zero(7))]{
 assert_eq!(one(0,&b).op,Op::MoveHalf{destination:V::Register(d),source1:Some(a),source2:V::Register(r),mask});
 }
 for (b,store,r,disp,mask) in [
 (&[0x62,0xf5,0x7e,0x0a,0x10,0x48,0x7f][..],false,1,254,M::Merge(2)),
 (&[0x62,0x45,0x7e,0x8f,0x10,0x7c,0x24,0x80],false,31,-256,M::Zero(7)),
 (&[0x62,0xf5,0x7e,0x0a,0x11,0x48,0x7f],true,1,254,M::Merge(2)),
 (&[0x62,0x45,0x7e,0x0f,0x11,0x7c,0x24,0x80],true,31,-256,M::Merge(7))]{
 let i=one(0,b);if store{assert!(matches!(i.op,Op::MoveHalf{destination:V::Memory(m),source1:None,source2:V::Register(x),mask:k} if x==r&&m.displacement==disp&&k==mask));}
 else{assert!(matches!(i.op,Op::MoveHalf{destination:V::Register(x),source1:None,source2:V::Memory(m),mask:k} if x==r&&m.displacement==disp&&k==mask));}
 }
}
#[test]fn assembler_word_fixtures(){
 for (b,d,s) in [
 ([0x62,0xf5,0x7d,8,0x6e,0xc8],O::Xmm(1),O::Gpr(0)),
 ([0x62,0x45,0x7d,8,0x6e,0xff],O::Xmm(31),O::Gpr(15)),
 ([0x62,0xf5,0x7d,8,0x7e,0xc8],O::Gpr(0),O::Xmm(1)),
 ([0x62,0x45,0x7d,8,0x7e,0xff],O::Gpr(15),O::Xmm(31))]{assert_eq!(one(0,&b).op,Op::MoveHalfWord{destination:d,source:s});}
 for (b,store,r,disp) in [
 (&[0x62,0xf5,0x7d,8,0x6e,0x48,0x7f][..],false,1,254),
 (&[0x62,0x45,0x7d,8,0x6e,0x7c,0x24,0x80],false,31,-256),
 (&[0x62,0xf5,0x7d,8,0x7e,0x48,0x7f],true,1,254),
 (&[0x62,0x45,0x7d,8,0x7e,0x7c,0x24,0x80],true,31,-256)]{
 let i=one(0,b);if store{assert!(matches!(i.op,Op::MoveHalfWord{destination:O::Memory(m),source:O::Xmm(x)} if x==r&&m.displacement==disp));}
 else{assert!(matches!(i.op,Op::MoveHalfWord{destination:O::Xmm(x),source:O::Memory(m)} if x==r&&m.displacement==disp));}
 }
}
#[test]fn reserved_fields(){
 for b in [[0x62,0xf5,0x6e,8,0x10,0x08],[0x62,0xf5,0x7e,0x89,0x11,0x08],[0x62,0xf5,0x7d,9,0x6e,0xc8],[0x62,0xf5,0x75,8,0x7e,0xc8],[0x62,0xf5,0x7d,0,0x6e,0xc8],[0x62,0xb5,0x7d,8,0x6e,0xc8],[0x62,0xf5,0xfd,8,0x7e,0xc8],[0x62,0xf5,0x6e,0x18,0x10,0xcb],[0x62,0xf5,0x6e,0x28,0x11,0xcb],[0x62,0xf5,0x7d,0x18,0x6e,0xc8]]{reject(&b);}
 assert_eq!(x86_decode::decode(Mode::X86,0,&[0x62,0xf5,0x7d,8,0x6e,0xc8]).unwrap().stop,Stop::Unsupported{offset:0});
}
#[test]fn rip_and_address_override(){
 let i=one(0x1000,&[0x62,0xf5,0x7e,8,0x11,0x0d,1,0,0,0]);assert!(matches!(i.op,Op::MoveHalf{destination:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));
 let i=one(0x1_0000_1000,&[0x64,0x67,0x62,0xf5,0x7d,8,0x6e,0x0d,1,0,0,0]);assert_eq!(i.address_width,32);assert!(i.segment_override.is_some());assert!(matches!(i.op,Op::MoveHalfWord{source:O::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
}
#[test]fn sib_and_uncompressed_displacement(){
 let i=one(0,&[0x62,0xb5,0x7d,8,0x7e,0x4c,0x60,0x80]);assert!(matches!(i.op,Op::MoveHalfWord{destination:O::Memory(m),..} if m.base==Base::Register(0)&&m.index==Some(12)&&m.scale==2&&m.displacement==-256));
 let i=one(0,&[0x62,0xf5,0x7e,8,0x10,0x88,1,0,0,0]);assert!(matches!(i.op,Op::MoveHalf{source2:V::Memory(m),..} if m.displacement==1));
}
#[test]fn truncation_and_stream(){
 for b in [&[0x62,0xf5,0x7d,8,0x7e,0x0d,1,0,0,0][..],&[0x62,0xf5,0x6e,8,0x10,0xcb]]{for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}
 let p=x86_decode::decode(Mode::X64,0,&[0x62,0xf5,0x6e,8,0x10,0xcb,0x62,0xf5,0x7d,8,0x6e,0xc8,0x90]).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);
}
