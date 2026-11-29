use negrodroid_core::x86_decode::{self,Mode,Op,VectorOperand as V,VectorWidth as W,WriteMask as M,HalfControl as C,CpuFeature,Avx512Requirements,Base,Target,Stop};
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
fn one(mode:Mode,pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(mode,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn vex(to:bool,ll:u8,d:u8,s:u8)->Vec<u8>{
 let (reg,rm)=if to{(s,d)}else{(d,s)};let map=if to{3}else{2};
 let mut b=vec![0xc4,(0xe0|map)^(((reg>>3)&1)<<7)^(((rm>>3)&1)<<5),0x79|(ll<<2),if to{0x1d}else{0x13},0xc0|((reg&7)<<3)|(rm&7)];
 if to{b.push(7);}b
}
fn evex(to:bool,ll:u8,d:u8,s:u8,extra:u8)->Vec<u8>{
 let (reg,rm)=if to{(s,d)}else{(d,s)};let map=if to{3}else{2};
 let p0=(0xf0|map)^(((reg>>3)&1)<<7)^(((reg>>4)&1)<<4)^(((rm>>3)&1)<<5)^(((rm>>4)&1)<<6);
 let mut b=vec![0x62,p0,0x7d,8|(ll<<5)|extra,if to{0x1d}else{0x13},0xc0|((reg&7)<<3)|(rm&7)];
 if to{b.push(7);}b
}
fn expected(to:bool,e:bool,w:W,d:u8,s:u8,mask:M,control:C,imm:u8)->Op{
 let narrow=if w==W::Bits512{W::Bits256}else{W::Bits128};
 let (destination_width,source_width)=if to{(narrow,w)}else{(w,narrow)};
 Op::LegacyHalfConvert{to_half:to,evex:e,width:w,destination_width,source_width,destination:V::Register(d),source:V::Register(s),immediate:if to{Some(imm)}else{None},mask,control}
}
#[test]fn vex_register_matrix(){
 for to in [false,true]{for ll in 0..2u8{for d in 0..16u8{for s in 0..16u8{
 let b=vex(to,ll,d,s);let i=one(Mode::X64,0,&b);assert_eq!(i.op,expected(to,false,WIDTHS[ll as usize],d,s,M::None,C::Default,7));assert_eq!(i.avx_feature(),Some(CpuFeature::F16c));assert_eq!(i.avx512_requirements(),None);
 if d<8&&s<8{assert_eq!(one(Mode::X86,0,&b).op,i.op);}
 }}}}
}
#[test]fn evex_register_matrix(){
 for to in [false,true]{for ll in 0..3u8{for d in 0..32u8{for s in 0..32u8{
 let b=evex(to,ll,d,s,0);let i=one(Mode::X64,0,&b);assert_eq!(i.op,expected(to,true,WIDTHS[ll as usize],d,s,M::None,C::Default,7));assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512F));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:ll!=2}));
 }}}}
}
#[test]fn raw_immediate_matrix(){
 for e in [false,true]{for ll in 0..if e{3}else{2}{for imm in 0..=255u8{
 let mut b=if e{evex(true,ll,1,3,0)}else{vex(true,ll,1,3)};*b.last_mut().unwrap()=imm;
 assert_eq!(one(Mode::X64,0,&b).op,expected(true,e,WIDTHS[ll as usize],1,3,M::None,C::Default,imm));
 }}}
}
#[test]fn displacement_matrix(){
 for to in [false,true]{for ll in 0..3u8{for d in 0..=255u8{
 let mut b=vec![0x62,if to{0xf3}else{0xf2},0x7d,8|(ll<<5),if to{0x1d}else{0x13},0x48,d];if to{b.push(7);}
 let i=one(Mode::X64,0,&b);let m=match i.op{Op::LegacyHalfConvert{destination:V::Memory(m),source:V::Register(1),..} if to=>m,Op::LegacyHalfConvert{destination:V::Register(1),source:V::Memory(m),..} if !to=>m,_=>panic!("unexpected {:?}",i.op)};
 assert_eq!(m.displacement,i64::from(d as i8)*(8i64<<ll));
 }}}
 for to in [false,true]{for ll in 0..2u8{for d in 0..=255u8{
 let mut b=vec![0xc4,if to{0xe3}else{0xe2},0x79|(ll<<2),if to{0x1d}else{0x13},0x48,d];if to{b.push(7);}
 assert!(matches!(one(Mode::X64,0,&b).op,Op::LegacyHalfConvert{destination:V::Memory(m),..}|Op::LegacyHalfConvert{source:V::Memory(m),..} if m.displacement==i64::from(d as i8)));
 }}}
}
#[test]fn evex_masks_and_sae(){
 for to in [false,true]{for ll in 0..3u8{for k in 1..8u8{for z in [0,128]{
 let b=evex(to,ll,31,29,k|z);assert_eq!(one(Mode::X64,0,&b).op,expected(to,true,WIDTHS[ll as usize],31,29,if z==0{M::Merge(k)}else{M::Zero(k)},C::Default,7));
 }}}}
 for to in [false,true]{for d in 0..32u8{for s in 0..32u8{let b=evex(to,0,d,s,16);assert_eq!(one(Mode::X64,0,&b).op,expected(to,true,W::Bits512,d,s,M::None,C::Sae,7));}}}
}
#[test]fn assembler_register_fixtures(){
 let cases:[(&[u8],bool,bool,W,u8,u8,M,C);12]=[
 (&[0xc4,0xe2,0x79,0x13,0xcb],false,false,W::Bits128,1,3,M::None,C::Default),
 (&[0xc4,0xe2,0x7d,0x13,0xcb],false,false,W::Bits256,1,3,M::None,C::Default),
 (&[0xc4,0xe3,0x79,0x1d,0xd9,7],true,false,W::Bits128,1,3,M::None,C::Default),
 (&[0xc4,0xe3,0x7d,0x1d,0xd9,7],true,false,W::Bits256,1,3,M::None,C::Default),
 (&[0x62,2,0x7d,0x8f,0x13,0xfd],false,true,W::Bits128,31,29,M::Zero(7),C::Default),
 (&[0x62,2,0x7d,0xaf,0x13,0xfd],false,true,W::Bits256,31,29,M::Zero(7),C::Default),
 (&[0x62,2,0x7d,0xcf,0x13,0xfd],false,true,W::Bits512,31,29,M::Zero(7),C::Default),
 (&[0x62,3,0x7d,0x8f,0x1d,0xef,7],true,true,W::Bits128,31,29,M::Zero(7),C::Default),
 (&[0x62,3,0x7d,0xaf,0x1d,0xef,7],true,true,W::Bits256,31,29,M::Zero(7),C::Default),
 (&[0x62,3,0x7d,0xcf,0x1d,0xef,7],true,true,W::Bits512,31,29,M::Zero(7),C::Default),
 (&[0x62,0xf2,0x7d,0x18,0x13,0xcb],false,true,W::Bits512,1,3,M::None,C::Sae),
 (&[0x62,0xf3,0x7d,0x18,0x1d,0xd9,7],true,true,W::Bits512,1,3,M::None,C::Sae)];
 for (b,to,e,w,d,s,m,c) in cases{assert_eq!(one(Mode::X64,0,b).op,expected(to,e,w,d,s,m,c,7));}
}
#[test]fn assembler_memory_fixtures(){
 for (b,disp,to) in [(&[0x62,0xf2,0x7d,0x48,0x13,0x48,0x7f][..],4064,false),(&[0x62,0xf3,0x7d,0x4a,0x1d,0x48,0x7f,7],4064,true),(&[0xc4,0xe2,0x79,0x13,0x88,0xf8,3,0,0],1016,false),(&[0xc4,0xe3,0x79,0x1d,0x88,0xf8,3,0,0,7],1016,true)]{
 let i=one(Mode::X64,0,b);assert!(matches!(i.op,Op::LegacyHalfConvert{to_half,destination:V::Memory(m),..}|Op::LegacyHalfConvert{to_half,source:V::Memory(m),..} if m.displacement==disp&&to_half==to));}
}
#[test]fn reserved_fields(){
 for b in [&[0xc4,0xe2,0x71,0x13,0xcb][..],&[0xc4,0xe2,0xf9,0x13,0xcb],&[0xc4,0xe3,0x78,0x1d,0xd9,7],&[0x62,0xf2,0x75,8,0x13,0xcb],&[0x62,0xf2,0x7d,0,0x13,0xcb],&[0x62,0xf2,0x7d,0x58,0x13,0x08],&[0x62,0xf3,0x7d,0x89,0x1d,0x08,7],&[0x62,0xf3,0x7d,0x38,0x1d,0xd9,7],&[0x62,0xf2,0x7d,0x68,0x13,0xcb],&[0x62,0xf2,0xfd,8,0x13,0xcb]]{reject(b);}
}
#[test]fn rip_eip_and_truncation(){
 let b=[0x62,0xf3,0x7d,0x48,0x1d,0x0d,1,0,0,0,7];
 assert!(matches!(one(Mode::X64,0x1000,&b).op,Op::LegacyHalfConvert{destination:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100c))));
 let b2=[0x64,0x67,0xc4,0xe3,0x79,0x1d,0x0d,1,0,0,0,7];let i=one(Mode::X64,0x1_0000_1000,&b2);assert!(matches!(i.op,Op::LegacyHalfConvert{destination:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));
 for b in [&b[..],&b2[..]]{for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}
}
#[test]fn feature_separation_stream(){
 let b=[0xc4,0xe2,0x79,0x13,0xcb,0x62,0xf2,0x7d,0x48,0x13,0xcb,0x62,0xf6,0x7d,0x48,0x13,0xcb,0x90];
 let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(CpuFeature::F16c),Some(CpuFeature::Avx512F),Some(CpuFeature::Avx512Fp16),None]);
}
