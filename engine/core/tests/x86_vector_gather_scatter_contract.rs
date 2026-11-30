use negrodroid_core::x86_decode::{self,Mode,Op,VectorWidth as W,VsibMemory,Base,Stop,CpuFeature as F,Avx512Requirements};
type Form=(u8,u8);
const FORMS:[Form;16]=[(0x90,32),(0x90,64),(0x91,32),(0x91,64),(0x92,32),(0x92,64),(0x93,32),(0x93,64),(0xa0,32),(0xa0,64),(0xa1,32),(0xa1,64),(0xa2,32),(0xa2,64),(0xa3,32),(0xa3,64)];
fn width(ll:u8)->W{match ll{0=>W::Bits128,1=>W::Bits256,_=>W::Bits512}}
fn enc(f:Form,d:u8,ix:u8,base:u8,ll:u8,k:u8,scale:u8,disp:u8)->Vec<u8>{vec![0x62,0xf2^(((d>>3)&1)<<7)^(((d>>4)&1)<<4)^(((ix>>3)&1)<<6)^(((base>>3)&1)<<5),0x7d|if f.1==64{128}else{0},(ll<<5)|((!(ix>>4)&1)<<3)|k,f.0,0x44|((d&7)<<3),(scale<<6)|((ix&7)<<3)|(base&7),disp]}
fn one(b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn expected(f:Form,ll:u8,d:u8,ix:u8,base:Base,k:u8,scale:u8,displacement:i64)->Op{let w=width(ll);let small=if ll==2{W::Bits256}else{W::Bits128};let ib=32u8<<(f.0&1);Op::VectorGatherScatter{scatter:f.0>=0xa0,floating:f.0&2!=0,width:w,data_width:if f.1<ib{small}else{w},data_bits:f.1,lanes:((128u16<<ll)/u16::from(f.1.max(ib))) as u8,vector:d,memory:VsibMemory{base,vector_index:ix,index_bits:ib,index_width:if ib<f.1{small}else{w},scale:1<<scale,displacement},mask_register:k}}
fn check(i:&x86_decode::Instruction,ll:u8){assert_eq!(i.avx_feature(),Some(F::Avx512F));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:F::Avx512F,vl:ll!=2}));}
#[test]fn register_index_matrix(){for f in FORMS{for ll in 0..3{for d in 0..32{for ix in 0..32{for scale in 0..4{let b=enc(f,d,ix,8,ll,3,scale,1);if f.0<0xa0&&d==ix{reject(&b);}else{let i=one(&b);assert_eq!(i.op,expected(f,ll,d,ix,Base::Register(8),3,scale,i64::from(f.1/8)));check(&i,ll);}}}}}}}
#[test]fn base_index_matrix(){for f in FORMS{for ll in 0..3{for base in 0..16{for ix in 0..32{let d=(ix+1)%32;let i=one(&enc(f,d,ix,base,ll,7,3,0));assert_eq!(i.op,expected(f,ll,d,ix,Base::Register(base),7,3,0));}}}}}
#[test]fn compressed_disp8(){for f in FORMS{for ll in 0..3{for disp in 0..=255{let i=one(&enc(f,31,28,8,ll,7,3,disp));assert_eq!(i.op,expected(f,ll,31,28,Base::Register(8),7,3,i64::from(disp as i8)*i64::from(f.1/8)));}}}}
#[test]fn all_nonzero_masks(){for f in FORMS{for ll in 0..3{for k in 1..8{let i=one(&enc(f,31,28,8,ll,k,0,0));assert_eq!(i.op,expected(f,ll,31,28,Base::Register(8),k,0,0));}}}}
#[test]fn assembler_register_fixtures(){let cases:[[u8;8];16]=[
[0x62,0xf2,0x7d,0x4b,0x90,0x4c,0xa0,0x7f],[0x62,0xf2,0xfd,0x4b,0x90,0x4c,0xa0,0x7f],
[0x62,0xf2,0x7d,0x4b,0x91,0x4c,0xa0,0x7f],[0x62,0xf2,0xfd,0x4b,0x91,0x4c,0xa0,0x7f],
[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f],[0x62,0xf2,0xfd,0x4b,0x92,0x4c,0xa0,0x7f],
[0x62,0xf2,0x7d,0x4b,0x93,0x4c,0xa0,0x7f],[0x62,0xf2,0xfd,0x4b,0x93,0x4c,0xa0,0x7f],
[0x62,2,0x7d,0x47,0xa0,0x7c,0xe0,0x80],[0x62,2,0xfd,0x47,0xa0,0x7c,0xe0,0x80],
[0x62,2,0x7d,0x47,0xa1,0x7c,0xe0,0x80],[0x62,2,0xfd,0x47,0xa1,0x7c,0xe0,0x80],
[0x62,2,0x7d,0x47,0xa2,0x7c,0xe0,0x80],[0x62,2,0xfd,0x47,0xa2,0x7c,0xe0,0x80],
[0x62,2,0x7d,0x47,0xa3,0x7c,0xe0,0x80],[0x62,2,0xfd,0x47,0xa3,0x7c,0xe0,0x80]];
for (n,b) in cases.into_iter().enumerate(){let f=FORMS[n];let i=one(&b);let e=if n<8{expected(f,2,1,4,Base::Register(0),3,2,127*i64::from(f.1/8))}else{expected(f,2,31,28,Base::Register(8),7,3,-128*i64::from(f.1/8))};assert_eq!(i.op,e);check(&i,2);}}
#[test]fn assembler_special_addresses(){for (b,n,ll,base,disp,aw) in [
(&[0x62,0xf2,0x7d,9,0x92,0x0c,0x65,0x78,0x56,0x34,0x12][..],4,0,Base::None,0x12345678,64),
(&[0x67,0x62,0xf2,0x7d,9,0x93,0x0c,0x60][..],6,0,Base::Register(0),0,32),
(&[0x62,0xf2,0xfd,0x29,0x92,0x4c,0x65,0][..],5,1,Base::Register(5),0,64),
(&[0x62,0xf2,0x7d,0x29,0x93,0x0c,0x60][..],6,1,Base::Register(0),0,64)]{let i=one(b);assert_eq!(i.address_width,aw);assert_eq!(i.op,expected(FORMS[n],ll,1,4,base,1,1,disp));check(&i,ll);}}
#[test]fn disp32_no_base_and_address_override(){for f in FORMS{let mut b=enc(f,1,4,13,0,3,2,0);b[5]&=0x3f;b.truncate(7);b.extend([0xff,0xff,0xff,0xff]);let i=one(&b);assert_eq!(i.op,expected(f,0,1,4,Base::None,3,2,-1));let mut p=vec![0x67];p.extend(&b);let i=one(&p);assert_eq!(i.op,expected(f,0,1,4,Base::None,3,2,0xffff_ffff));assert_eq!(i.address_width,32);let mut b=enc(f,1,4,13,0,3,2,0);b[5]=(b[5]&0x3f)|0x80;b.truncate(7);b.extend([0,0,0,0x80]);let i=one(&b);assert_eq!(i.op,expected(f,0,1,4,Base::Register(13),3,2,i64::from(i32::MIN)));}}
#[test]fn invalid_fields(){for f in FORMS{let b=enc(f,1,4,0,0,3,0,0);for bit in [0x10,0x80]{let mut x=b.clone();x[3]|=bit;reject(&x);}let mut x=b.clone();x[3]&=!7;reject(&x);let mut x=b.clone();x[3]|=0x60;reject(&x);for v in 1..16{let mut x=b.clone();x[2]^=v<<3;reject(&x);}let mut x=b.clone();x[5]=0xc4;reject(&x);let mut x=b.clone();x[5]=0x45;reject(&x);if f.0<0xa0{reject(&enc(f,17,17,0,0,3,0,0));}else{let i=one(&enc(f,17,17,0,0,3,0,0));assert_eq!(i.op,expected(f,0,17,17,Base::Register(0),3,0,0));}}}
#[test]fn truncation(){for f in FORMS{let mut b=enc(f,31,28,8,2,7,3,0);b[5]=(b[5]&0x3f)|0x80;b.truncate(7);b.extend([1,2,3,4]);for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0},"{:x?}",&b[..n]);}}}
#[test]fn mixed_stream(){let mut b=enc(FORMS[4],31,4,8,2,3,2,127);b.extend(enc(FORMS[15],31,28,8,2,7,3,128));b.extend([0x62,0xf1,0x7c,0x4b,0x5a,0xca,0x90]);let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.len(),4);assert!(matches!(p.instructions[0].op,Op::VectorGatherScatter{scatter:false,mask_register:3,..}));assert!(matches!(p.instructions[1].op,Op::VectorGatherScatter{scatter:true,mask_register:7,..}));assert!(matches!(p.instructions[2].op,Op::VectorFpConvert{..}));}
