use negrodroid_core::x86_decode::{self,Mode,Op,WordOrganizeKind as K,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const WDS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
const PERMS:[(u8,K);3]=[(0x8d,K::Permute),(0x75,K::PermuteIndexDestination),(0x7d,K::PermuteTableDestination)];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn reg(map:u8,op:u8,ppw:u8,d:u8,a:u8,r:u8,p2:u8)->Vec<u8>{
 let p0=(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6);
 let mut b=vec![0x62,p0,((!a&15)<<3)|4|ppw,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)];if op==0x70{b.push(0x75);}b
}
fn check(i:&x86_decode::Instruction,w:W){assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Bw));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Bw,vl:w!=W::Bits512}));}
#[test]fn permute_register_matrix(){
 for (op,kind) in PERMS{for (ll,w) in WDS.iter().copied().enumerate(){for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
 let i=one(0,&reg(2,op,0x81,d,a,r,(ll as u8)<<5));assert_eq!(i.op,Op::WordOrganize{kind,width:w,destination:d,source1:Some(a),source2:V::Register(r),immediate:None,mask:M::None});check(&i,w);
 }}}}}
}
#[test]fn unary_register_matrix(){
 for (map,op,pp,k) in [(2,0x79,1,K::Broadcast),(1,0x70,2,K::ShuffleHigh),(1,0x70,3,K::ShuffleLow)]{for (ll,w) in WDS.iter().copied().enumerate(){for d in 0..32u8{for r in 0..32u8{
 let i=one(0,&reg(map,op,pp,d,0,r,(ll as u8)<<5));assert_eq!(i.op,Op::WordOrganize{kind:k,width:w,destination:d,source1:None,source2:V::Register(r),immediate:if op==0x70{Some(0x75)}else{None},mask:M::None});check(&i,w);
 }}}}
}
#[test]fn gpr_broadcast_matrix(){
 for (ll,w) in WDS.iter().copied().enumerate(){for d in 0..32u8{for r in 0..16u8{
 let i=one(0,&reg(2,0x7b,1,d,0,r,(ll as u8)<<5));assert_eq!(i.op,Op::WordBroadcastGpr{width:w,destination:d,source:r,mask:M::None});check(&i,w);
 }}}
}
#[test]fn shuffle_immediates(){
 for pp in [2,3]{for ll in 0..3u8{for imm in 0..=255u8{for d in 0..32u8{
 let mut b=reg(1,0x70,pp,d,0,31-d,ll<<5);b[6]=imm;
 assert!(matches!(one(0,&b).op,Op::WordOrganize{immediate:Some(v),..} if v==imm));
 }}}}
}
#[test]fn memory_tuples(){
 for (map,op,p1,k) in [(2,0x8d,0xed,K::Permute),(2,0x75,0xed,K::PermuteIndexDestination),(2,0x7d,0xed,K::PermuteTableDestination),(2,0x79,0x7d,K::Broadcast),(1,0x70,0x7e,K::ShuffleHigh),(1,0x70,0x7f,K::ShuffleLow)]{for ll in 0..3u8{for d in 0..=255u8{
 let mut b=vec![0x62,0xf0|map,p1,8|(ll<<5),op,0x48,d];if op==0x70{b.push(0xff);}
 let scale=if k==K::Broadcast{2}else{16i64<<ll};
 assert!(matches!(one(0,&b).op,Op::WordOrganize{kind,source2:V::Memory(m),..} if kind==k&&m.displacement==i64::from(d as i8)*scale));
 }}}
}
#[test]fn masks(){
 for (map,op,pp,a) in [(2,0x8d,0x81,30),(2,0x75,0x81,30),(2,0x7d,0x81,30),(2,0x79,1,0),(2,0x7b,1,0),(1,0x70,2,0),(1,0x70,3,0)]{for ll in 0..3u8{for k in 1..8u8{for z in [0,128]{
 let i=one(0,&reg(map,op,pp,31,a,if op==0x7b{15}else{29},(ll<<5)|k|z));
 let expected=if z==0{M::Merge(k)}else{M::Zero(k)};
 assert!(matches!(i.op,Op::WordOrganize{mask,..}|Op::WordBroadcastGpr{mask,..} if mask==expected));
 }}}}
}
#[test]fn independent_register_fixtures(){
 for (b,kind,w,d,a,r,imm,mask) in [
 (&[0x62,0xf2,0xed,0x48,0x8d,0xcb][..],K::Permute,W::Bits512,1,Some(2),3,None,M::None),
 (&[0x62,0xf2,0xed,0x48,0x75,0xcb],K::PermuteIndexDestination,W::Bits512,1,Some(2),3,None,M::None),
 (&[0x62,0xf2,0xed,0x48,0x7d,0xcb],K::PermuteTableDestination,W::Bits512,1,Some(2),3,None,M::None),
 (&[0x62,0xf2,0x7d,0x48,0x79,0xcb],K::Broadcast,W::Bits512,1,None,3,None,M::None),
 (&[0x62,0xf1,0x7e,0x48,0x70,0xcb,0x75],K::ShuffleHigh,W::Bits512,1,None,3,Some(0x75),M::None),
 (&[0x62,0xf1,0x7f,0x48,0x70,0xcb,0x75],K::ShuffleLow,W::Bits512,1,None,3,Some(0x75),M::None),
 (&[0x62,2,0x8d,0xa7,0x8d,0xfd],K::Permute,W::Bits256,31,Some(30),29,None,M::Zero(7)),
 (&[0x62,2,0x8d,6,0x75,0xfd],K::PermuteIndexDestination,W::Bits128,31,Some(30),29,None,M::Merge(6)),
 (&[0x62,2,0x8d,0xc7,0x7d,0xfd],K::PermuteTableDestination,W::Bits512,31,Some(30),29,None,M::Zero(7)),
 (&[0x62,2,0x7d,0xaf,0x79,0xfd],K::Broadcast,W::Bits256,31,None,29,None,M::Zero(7)),
 (&[0x62,1,0x7e,0xaf,0x70,0xfd,0xff],K::ShuffleHigh,W::Bits256,31,None,29,Some(255),M::Zero(7)),
 (&[0x62,1,0x7f,0x0e,0x70,0xfd,0xff],K::ShuffleLow,W::Bits128,31,None,29,Some(255),M::Merge(6))]{
 assert_eq!(one(0,b).op,Op::WordOrganize{kind,width:w,destination:d,source1:a,source2:V::Register(r),immediate:imm,mask});}
 assert_eq!(one(0,&[0x62,0xf2,0x7d,0x48,0x7b,0xc8]).op,Op::WordBroadcastGpr{width:W::Bits512,destination:1,source:0,mask:M::None});
 assert_eq!(one(0,&[0x62,0x42,0x7d,0x0e,0x7b,0xff]).op,Op::WordBroadcastGpr{width:W::Bits128,destination:31,source:15,mask:M::Merge(6)});
}
#[test]fn independent_memory_fixtures(){
 for (b,k,disp) in [(&[0x62,0xf2,0xed,0x48,0x8d,0x48,0x7f][..],K::Permute,8128),(&[0x62,0xf2,0xed,0x28,0x75,0x48,0x80],K::PermuteIndexDestination,-4096),(&[0x62,0xf2,0xed,8,0x7d,0x48,0x7f],K::PermuteTableDestination,2032),(&[0x62,0xf2,0x7d,0x48,0x79,0x48,0x7f],K::Broadcast,254),(&[0x62,0xf1,0x7e,0x48,0x70,0x48,0x7f,0xff],K::ShuffleHigh,8128)]{
 assert!(matches!(one(0,b).op,Op::WordOrganize{kind,source2:V::Memory(m),..} if kind==k&&m.displacement==disp));}
}
#[test]fn reserved_fields(){
 for b in [&[0x62,0xf2,0xed,0x58,0x8d,0xcb][..],&[0x62,0xf2,0xed,0x58,0x75,0x08],&[0x62,0xf2,0x6d,8,0x79,0xcb],&[0x62,0xf2,0x7d,0,0x79,0xcb],&[0x62,0xf2,0x7d,8,0x7b,0x08],&[0x62,0xb2,0x7d,8,0x7b,0xcb],&[0x62,0xf1,0x76,8,0x70,0xcb,0],&[0x62,0xf2,0xed,0xc8,0x8d,0xcb],&[0x62,0xf2,0xed,0x68,0x8d,0xcb]]{reject(b);}
}
#[test]fn address_and_stream(){
 let b=[0x62,0xf1,0x7f,0x48,0x70,0x0d,1,0,0,0,0xff];
 assert!(matches!(one(0x1000,&b).op,Op::WordOrganize{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100c))));
 for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}
 let b=[0x64,0x67,0x62,0xf1,0x7e,0x48,0x70,0x0d,1,0,0,0,0xff];assert!(matches!(one(0x1_0000_1000,&b).op,Op::WordOrganize{source2:V::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100e))));
 let b=[0x62,0xf2,0xed,0x48,0x8d,0xcb,0x62,0xf2,0x7d,0x48,0x7b,0xc8,0x90];let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);
}
