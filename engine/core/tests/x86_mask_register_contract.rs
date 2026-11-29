use negrodroid_core::x86_decode::{self,Mode,Op,MaskOperation as K,MaskLogic as L,MaskOperand as O,CpuFeature as F,Avx512Requirements,Base,Target,Stop};
const BITS:[u8;4]=[8,16,32,64];
const LOGIC:[(u8,K);7]=[(0x41,K::And),(0x42,K::AndNot),(0x45,K::Or),(0x47,K::Xor),(0x46,K::Xnor),(0x4a,K::Add),(0x44,K::Not)];
fn one(pc:u64,b:&[u8])->x86_decode::Instruction{let p=x86_decode::decode(Mode::X64,pc,b).unwrap();assert_eq!(p.stop,Stop::Complete,"{:x?}",b);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);assert_eq!(p.instructions[0].bytes,b);p.instructions.into_iter().next().unwrap()}
fn reject(b:&[u8]){let p=x86_decode::decode(Mode::X64,0,b).unwrap();assert_eq!(p.stop,Stop::Unsupported{offset:0},"{:x?}",b);assert_eq!(p.consumed,0);}
fn feature(bits:u8,op:u8)->F{match bits{8=>F::Avx512Dq,16 if matches!(op,0x4a|0x99)=>F::Avx512Dq,16=>F::Avx512F,_=>F::Avx512Bw}}
fn check(i:&x86_decode::Instruction,f:F){assert_eq!(i.avx_feature(),Some(f));assert_eq!(i.avx512_requirements(),Some(Avx512Requirements{extension:f,vl:false}));}
fn reg(bits:u8,op:u8,d:u8,a:u8,r:u8,wide:bool)->Vec<u8>{
 let w=bits>=32;let pp=if bits==8||bits==32{1}else{0};let f=((!a&15)<<3)|if wide{4}else{0}|pp;
 let mut b=if w{vec![0xc4,0xe1,f|128]}else{vec![0xc5,f|128]};b.extend_from_slice(&[op,0xc0|(d<<3)|r]);b
}
fn expected(bits:u8,op:u8,k:K,d:u8,a:u8,r:u8)->Op{let s=if k==K::Not{None}else{Some(a)};if bits==16{let old=match k{K::And=>Some(L::And),K::Or=>Some(L::Or),K::Xor=>Some(L::Xor),K::Not=>Some(L::Not),_=>None};if let Some(kind)=old{return Op::MaskWord{kind,destination:d,source1:s,source2:r};}}
 Op::MaskCompute{kind:k,bits,destination:d,source1:s,source2:r,feature:feature(bits,op)}}
fn mov(bits:u8,op:u8,reg:u8,rm:u8)->Vec<u8>{
 let gpr=matches!(op,0x92|0x93);let w=bits==64||bits==32&&!gpr;let pp=if gpr{match bits{8=>1,16=>0,_=>3}}else if bits==8||bits==32{1}else{0};
 let f=0x78|pp;let rex=((reg>>3)<<2)|(rm>>3);
 let mut b=if w||rex&1!=0{vec![0xc4,0xe1^(rex<<5),f|if w{128}else{0}]}else{vec![0xc5,(f|128)^((reg>>3)<<7)]};
 b.extend_from_slice(&[op,0xc0|((reg&7)<<3)|(rm&7)]);b
}
#[test]fn logic_register_matrix(){for bits in BITS{for (op,k) in LOGIC{for d in 0..8u8{for r in 0..8u8{for a in 0..if k==K::Not{1}else{8}{let i=one(0,&reg(bits,op,d,a,r,k!=K::Not));assert_eq!(i.op,expected(bits,op,k,d,a,r));check(&i,feature(bits,op));}}}}}}
#[test]fn test_register_matrix(){for bits in BITS{for op in [0x98,0x99]{for a in 0..8u8{for b in 0..8u8{let i=one(0,&reg(bits,op,a,0,b,false));assert_eq!(i.op,Op::MaskTest{or:op==0x98,bits,source1:a,source2:b,feature:feature(bits,op)});check(&i,feature(bits,op));}}}}}
#[test]fn transfer_register_matrix(){for bits in BITS{for k in 0..8u8{for r in 0..8u8{let i=one(0,&mov(bits,0x90,k,r));assert_eq!(i.op,Op::MaskTransfer{bits,destination:O::K(k),source:O::K(r),feature:feature(bits,0x90)});check(&i,feature(bits,0x90));}for r in 0..16u8{for (op,d,s,reg,rm) in [(0x92,O::K(k),O::Gpr(r),k,r),(0x93,O::Gpr(r),O::K(k),r,k)]{let i=one(0,&mov(bits,op,reg,rm));assert_eq!(i.op,Op::MaskTransfer{bits,destination:d,source:s,feature:feature(bits,op)});check(&i,feature(bits,op));}}}}}
#[test]fn transfer_memory_matrix(){for bits in BITS{for op in [0x90,0x91]{for d in 0..=255u8{let mut b=mov(bits,op,1,0);*b.last_mut().unwrap()=0x48;b.push(d);let i=one(0,&b);let m=match i.op{Op::MaskTransfer{destination:O::Memory(m),source:O::K(1),..} if op==0x91=>m,Op::MaskTransfer{destination:O::K(1),source:O::Memory(m),..} if op==0x90=>m,_=>panic!("unexpected {:?}",i.op)};assert_eq!(m.displacement,i64::from(d as i8));}}}}
#[test]fn assembler_logic(){for bits in BITS{for (op,k) in LOGIC{let w=bits>=32;let pp=if bits==8||bits==32{1}else{0};let f=if k==K::Not{0xf8|pp}else{0xec|pp};let mut b=if w{vec![0xc4,0xe1,f]}else{vec![0xc5,f]};b.extend_from_slice(&[op,if k==K::Not{0xca}else{0xcb}]);assert_eq!(one(0,&b).op,expected(bits,op,k,1,if k==K::Not{0}else{2},if k==K::Not{2}else{3}));}for op in [0x98,0x99]{let f=0xf8|if bits==8||bits==32{1}else{0};let mut b=if bits>=32{vec![0xc4,0xe1,f]}else{vec![0xc5,f]};b.extend_from_slice(&[op,0xca]);assert_eq!(one(0,&b).op,Op::MaskTest{or:op==0x98,bits,source1:1,source2:2,feature:feature(bits,op)});}}}
#[test]fn assembler_transfers(){for (bits,kk,from,to) in [
(8,&[0xc5,0xf9,0x90,0xcb][..],&[0xc4,0xc1,0x79,0x92,0xcf][..],&[0xc5,0x79,0x93,0xf9][..]),
(16,&[0xc5,0xf8,0x90,0xcb],&[0xc4,0xc1,0x78,0x92,0xcf],&[0xc5,0x78,0x93,0xf9]),
(32,&[0xc4,0xe1,0xf9,0x90,0xcb],&[0xc4,0xc1,0x7b,0x92,0xcf],&[0xc5,0x7b,0x93,0xf9]),
(64,&[0xc4,0xe1,0xf8,0x90,0xcb],&[0xc4,0xc1,0xfb,0x92,0xcf],&[0xc4,0x61,0xfb,0x93,0xf9])]{for (b,d,s) in [(kk,O::K(1),O::K(3)),(from,O::K(1),O::Gpr(15)),(to,O::Gpr(15),O::K(1))]{assert_eq!(one(0,b).op,Op::MaskTransfer{bits,destination:d,source:s,feature:feature(bits,0x90)});}}}
#[test]fn assembler_memory(){for (bits,f) in [(8,0x79),(16,0x78),(32,0xf9),(64,0xf8)]{for op in [0x90,0x91]{let b=[0xc4,0x81,f,op,0x4c,0x6c,0x7f];let i=one(0,&b);assert!(matches!(i.op,Op::MaskTransfer{destination:O::Memory(m),..}|Op::MaskTransfer{source:O::Memory(m),..} if m.base==Base::Register(12)&&m.index==Some(13)&&m.scale==2&&m.displacement==127));check(&i,feature(bits,op));}}}
#[test]fn guards(){for bits in BITS{for (op,k) in LOGIC{let b=reg(bits,op,1,if k==K::Not{0}else{2},3,k!=K::Not);let mut q=b.clone();let n=q.len()-3;q[n]^=4;reject(&q);let mut q=b.clone();*q.last_mut().unwrap()=0x08;reject(&q);}let b=reg(bits,0x99,1,2,3,false);reject(&b);let b=mov(bits,0x91,1,3);reject(&b);let mut b=mov(bits,0x92,1,3);*b.last_mut().unwrap()=0x08;reject(&b);}}
#[test]fn address_and_truncation(){let b=[0xc5,0xf8,0x90,0x0d,1,0,0,0];assert!(matches!(one(0x1000,&b).op,Op::MaskTransfer{source:O::Memory(m),..} if m.base==Base::Rip&&m.rip_target==Some(Target::Address(0x1009))));let b2=[0x64,0x67,0xc4,0xe1,0xf8,0x91,0x0d,1,0,0,0];assert!(matches!(one(0x1_0000_1000,&b2).op,Op::MaskTransfer{destination:O::Memory(m),..} if m.base==Base::Eip&&m.rip_target==Some(Target::Address(0x100c))));for b in [&b[..],&b2[..]]{for n in 1..b.len(){assert_eq!(x86_decode::decode(Mode::X64,0,&b[..n]).unwrap().stop,Stop::Truncated{offset:0});}}}
#[test]fn stream_and_feature_exception(){let b=[0xc5,0xec,0x41,0xcb,0xc5,0xec,0x4a,0xcb,0xc5,0xf8,0x99,0xcb,0xc4,0xe1,0xf8,0x90,0xcb,0x90];let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.instructions.iter().map(|i|i.avx_feature()).collect::<Vec<_>>(),[Some(F::Avx512F),Some(F::Avx512Dq),Some(F::Avx512Dq),Some(F::Avx512Bw),None]);}
