use negrodroid_core::x86_decode::{self,Mode,Op,BwPackKind as K,VectorWidth as W,VectorOperand as V,WriteMask as M,CpuFeature,Avx512Requirements,Base,Target,Stop};
const WIDTHS:[W;3]=[W::Bits128,W::Bits256,W::Bits512];
const FORMS:[(u8,u8,u8,u8,K);8]=[(1,0x63,16,8,K::PackSaturating{signed_output:true}),(1,0x67,16,8,K::PackSaturating{signed_output:false}),(1,0x6b,32,16,K::PackSaturating{signed_output:true}),(2,0x2b,32,16,K::PackSaturating{signed_output:false}),(1,0x60,8,8,K::Unpack{high:false}),(1,0x68,8,8,K::Unpack{high:true}),(1,0x61,16,16,K::Unpack{high:false}),(1,0x69,16,16,K::Unpack{high:true})];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn reg(map:u8,op:u8,d:u8,a:u8,r:u8,p2:u8)->[u8;6]{[0x62,(0xf0|map)^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((r>>3)&1)<<5)^(((r>>4)&1)<<6),((!a&15)<<3)|5,p2|((!(a>>4)&1)<<3),op,0xc0|((d&7)<<3)|(r&7)]}
fn expected(kind:K,ib:u8,ob:u8,w:W,d:u8,a:u8,r:u8,mask:M)->Op{Op::BwPack{kind,width:w,input_bits:ib,output_bits:ob,destination:d,source1:a,source2:V::Register(r),mask,broadcast:false}}
#[test]fn register_matrix(){for (map,op,ib,ob,kind) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..32u8{for a in 0..32u8{for r in 0..32u8{
let i=one(0,&reg(map,op,d,a,r,(ll as u8)<<5));assert_eq!(i.op,expected(kind,ib,ob,w,d,a,r,M::None));assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Bw));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:CpuFeature::Avx512Bw,vl:ll!=2}));
}}}}}}
#[test]fn full_tuple_matrix(){for (map,op,ib,ob,k) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..=255u8{
let b=[0x62,0xf0|map,0x6d,8|((ll as u8)<<5),op,0x48,d];assert!(matches!(one(0,&b).op,Op::BwPack{kind,width,input_bits,output_bits,source2:V::Memory(m),broadcast:false,..} if kind==k&&width==w&&input_bits==ib&&output_bits==ob&&m.displacement==i64::from(d as i8)*(16i64<<ll)));
}}}}
#[test]fn broadcast_tuple_matrix(){for (map,op,ib,ob,k) in FORMS{if ib!=32{continue;}for (ll,w) in WIDTHS.iter().copied().enumerate(){for d in 0..=255u8{
let b=[0x62,0xf0|map,0x6d,0x18|((ll as u8)<<5),op,0x48,d];assert!(matches!(one(0,&b).op,Op::BwPack{kind,width,input_bits,output_bits,source2:V::Memory(m),broadcast:true,..} if kind==k&&width==w&&input_bits==ib&&output_bits==ob&&m.displacement==i64::from(d as i8)*4));
}}}}
#[test]fn mask_matrix(){for (map,op,ib,ob,k) in FORMS{for (ll,w) in WIDTHS.iter().copied().enumerate(){for m in 1..8u8{for z in [0,128]{assert_eq!(one(0,&reg(map,op,31,30,29,((ll as u8)<<5)|m|z)).op,expected(k,ib,ob,w,31,30,29,if z==0{M::Merge(m)}else{M::Zero(m)}));}}}}}
#[test]fn assembler_register_fixtures(){for (b,ib,ob,k) in [
([0x62,0xf1,0x6d,0x48,0x63,0xcb],16,8,K::PackSaturating{signed_output:true}),([0x62,0xf1,0x6d,0x48,0x67,0xcb],16,8,K::PackSaturating{signed_output:false}),([0x62,0xf1,0x6d,0x48,0x6b,0xcb],32,16,K::PackSaturating{signed_output:true}),([0x62,0xf2,0x6d,0x48,0x2b,0xcb],32,16,K::PackSaturating{signed_output:false}),([0x62,0xf1,0x6d,0x48,0x60,0xcb],8,8,K::Unpack{high:false}),([0x62,0xf1,0x6d,0x48,0x68,0xcb],8,8,K::Unpack{high:true}),([0x62,0xf1,0x6d,0x48,0x61,0xcb],16,16,K::Unpack{high:false}),([0x62,0xf1,0x6d,0x48,0x69,0xcb],16,16,K::Unpack{high:true})]{assert_eq!(one(0,&b).op,expected(k,ib,ob,W::Bits512,1,2,3,M::None));}
assert_eq!(one(0,&[0x62,1,0x0d,0x87,0x63,0xfd]).op,expected(K::PackSaturating{signed_output:true},16,8,W::Bits128,31,30,29,M::Zero(7)));
assert_eq!(one(0,&[0x62,2,0x0d,0x26,0x2b,0xfd]).op,expected(K::PackSaturating{signed_output:false},32,16,W::Bits256,31,30,29,M::Merge(6)));
assert_eq!(one(0,&[0x62,1,0x0d,0xc7,0x68,0xfd]).op,expected(K::Unpack{high:true},8,8,W::Bits512,31,30,29,M::Zero(7)));}
#[test]fn assembler_full_memory(){for (b,k,ib,ob,w,d,mask) in [
([0x62,0xf1,0x6d,0x4a,0x6b,0x48,0x7f],K::PackSaturating{signed_output:true},32,16,W::Bits512,8128,M::Merge(2)),
([0x62,0xf1,0x6d,0x29,0x67,0x48,0x80],K::PackSaturating{signed_output:false},16,8,W::Bits256,-4096,M::Merge(1)),
([0x62,0xf1,0x6d,0x09,0x61,0x48,0x7f],K::Unpack{high:false},16,16,W::Bits128,2032,M::Merge(1))]{
assert!(matches!(one(0,&b).op,Op::BwPack{kind,width,input_bits,output_bits,destination:1,source1:2,source2:V::Memory(m),mask:mm,broadcast:false} if kind==k&&width==w&&input_bits==ib&&output_bits==ob&&m.displacement==d&&mm==mask));}}
#[test]fn assembler_broadcast(){for (b,w,d,mask,signed) in [
([0x62,0xf1,0x6d,0x9a,0x6b,0x48,0x7f],W::Bits128,508,M::Zero(2),true),
([0x62,0xf1,0x6d,0x38,0x6b,0x48,0x80],W::Bits256,-512,M::None,true),
([0x62,0xf1,0x6d,0x58,0x6b,0x48,0x7f],W::Bits512,508,M::None,true),
([0x62,0xf2,0x6d,0x18,0x2b,0x48,0x80],W::Bits128,-512,M::None,false),
([0x62,0xf2,0x6d,0x39,0x2b,0x48,0x7f],W::Bits256,508,M::Merge(1),false),
([0x62,0xf2,0x6d,0xdf,0x2b,0x48,0x80],W::Bits512,-512,M::Zero(7),false)]{
assert!(matches!(one(0,&b).op,Op::BwPack{kind:K::PackSaturating{signed_output},width,input_bits:32,output_bits:16,source2:V::Memory(m),mask:mm,broadcast:true,..} if signed_output==signed&&width==w&&m.displacement==d&&mm==mask));}}
#[test]fn invalid_broadcast_and_mask(){for (map,op,ib,_,_) in FORMS{for ll in 0..3u8{reject(&reg(map,op,1,2,3,(ll<<5)|16));if ib!=32{reject(&[0x62,0xf0|map,0x6d,0x18|(ll<<5),op,0x48,0]);}}reject(&reg(map,op,1,2,3,0x80));reject(&reg(map,op,1,2,3,0x60));}}
#[test]fn canonical_prefix_guards(){for (map,op,_,_,_) in FORMS{for p1 in [0x6c,0x6e,0x6f,0xed]{reject(&[0x62,0xf0|map,p1,0x48,op,0xcb]);}}}
#[test]fn address_and_stream(){let b=[0x62,0xf1,0x6d,0x48,0x63,0x0d,1,0,0,0];assert!(matches!(one(0x1000,&b).op,Op::BwPack{source2:V::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x100b))));for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}let b=[0x64,0x67,0x62,0xf2,0x6d,0x58,0x2b,0x0d,1,0,0,0];assert!(matches!(one(0x1_0000_1000,&b).op,Op::BwPack{source2:V::Memory(m),broadcast:true,..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100d))));assert!(matches!(one(0,&[0x62,0xb1,0x6d,0x28,0x61,0x4c,0x60,0x80]).op,Op::BwPack{source2:V::Memory(m),..} if m.base==Base::Register(0)&&m.index==Some(12)&&m.scale==2&&m.displacement==-4096));assert!(matches!(one(0,&[0x62,0xf2,0x6d,0x58,0x2b,0x88,1,0,0,0]).op,Op::BwPack{source2:V::Memory(m),..} if m.displacement==1));let b=[0x62,0xf1,0x6d,0x48,0x63,0xcb,0x62,0xf2,0x6d,0x48,0x2b,0xcb,0x90];let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),3);}
