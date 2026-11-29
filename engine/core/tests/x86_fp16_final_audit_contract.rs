//! Independent canonical register encodings: GNU as/objdump 2.44,
//! Intel 347407-001US revision 1.0, chapter 5. No target execution.
use negrodroid_core::x86_decode::{self,Mode,Op,SseKind as S,HalfConvertKind as F,HalfIntegerKind as I,HalfMathKind as H,FmaKind as K,FmaOrder as R,CpuFeature,Stop};
use std::collections::BTreeSet;
fn corpus()->Vec<(&'static str,Vec<u8>)>{
 include_str!("fixtures/fp16_canonical_registers.txt").lines().map(|l|{
 let (name,hex)=l.split_once(' ').unwrap();assert_eq!(hex.len()%2,0);
 (name,(0..hex.len()).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect())
 }).collect()
}
fn suffix(scalar:bool)->&'static str{if scalar{"sh"}else{"ph"}}
fn arithmetic(kind:S,scalar:bool)->String{
 let name=match kind{S::Add=>"add",S::Sub=>"sub",S::Mul=>"mul",S::Div=>"div",S::Min=>"min",S::Max=>"max",S::Sqrt=>"sqrt",_=>panic!("unexpected arithmetic")};
 format!("v{}{}",name,suffix(scalar))
}
fn mnemonic(op:Op)->String{
 match op{
 Op::PackedHalf{kind,..}=>arithmetic(kind,false),
 Op::ControlledHalf{kind,scalar,..}=>arithmetic(kind,scalar),
 Op::ConvertHalf{kind,..}=>match kind{F::HalfToSingle=>"vcvtph2psx",F::SingleToHalf=>"vcvtps2phx",F::HalfToDouble=>"vcvtph2pd",F::DoubleToHalf=>"vcvtpd2ph"}.into(),
 Op::ScalarConvertHalf{kind,..}=>match kind{F::HalfToSingle=>"vcvtsh2ss",F::SingleToHalf=>"vcvtss2sh",F::HalfToDouble=>"vcvtsh2sd",F::DoubleToHalf=>"vcvtsd2sh"}.into(),
 Op::HalfInteger{kind,signed,..}=>{
 let i=if signed{"si"}else{"usi"};match kind{I::IntegerToHalf=>format!("vcvt{}2sh",i),I::HalfToInteger=>format!("vcvtsh2{}",i),I::HalfToIntegerTruncate=>format!("vcvttsh2{}",i)}
 },
 Op::PackedHalfInteger{kind,signed,lane_bits,..}=>{
 let i=match (lane_bits,signed){(16,true)=>"w",(16,false)=>"uw",(32,true)=>"dq",(32,false)=>"udq",(64,true)=>"qq",(64,false)=>"uqq",_=>panic!("integer width")};
 match kind{I::IntegerToHalf=>format!("vcvt{}2ph",i),I::HalfToInteger=>format!("vcvtph2{}",i),I::HalfToIntegerTruncate=>format!("vcvttph2{}",i)}
 },
 Op::FusedHalf{kind,order,scalar,..}=>{
 let k=match kind{K::Add=>"fmadd",K::Sub=>"fmsub",K::NegAdd=>"fnmadd",K::NegSub=>"fnmsub",K::AddSub=>"fmaddsub",K::SubAdd=>"fmsubadd"};
 let o=match order{R::Order132=>"132",R::Order213=>"213",R::Order231=>"231"};
 format!("v{}{}{}",k,o,suffix(scalar))
 },
 Op::HalfCompare{scalar,..}=>format!("vcmp{}",suffix(scalar)),
 Op::HalfClass{scalar,..}=>format!("vfpclass{}",suffix(scalar)),
 Op::HalfCompareFlags{unordered,..}=>if unordered{"vucomish"}else{"vcomish"}.into(),
 Op::HalfMath{kind,scalar,..}=>{
 let n=match kind{H::GetExponent=>"getexp",H::GetMantissa=>"getmant",H::Reciprocal=>"rcp",H::ReciprocalSqrt=>"rsqrt",H::Scale=>"scalef",H::Reduce=>"reduce",H::RoundScale=>"rndscale"};format!("v{}{}",n,suffix(scalar))
 },
 Op::ComplexHalf{accumulate,conjugate,scalar,..}=>{
 let n=match (accumulate,conjugate){(false,false)=>"fmulc",(false,true)=>"fcmulc",(true,false)=>"fmaddc",(true,true)=>"fcmaddc"};format!("v{}{}",n,suffix(scalar))
 },
 Op::MoveHalf{..}=>"vmovsh".into(),Op::MoveHalfWord{..}=>"vmovw".into(),
 _=>panic!("unexpected FP16 operation {:?}",op)
 }
}
#[test]fn canonical_mnemonic_inventory(){
 let c=corpus();assert_eq!(c.len(),106);let mut names=BTreeSet::new();let mut encodings=BTreeSet::new();
 for (name,b) in c{
 assert!(names.insert(name),"duplicate name {}",name);assert!(encodings.insert(b.clone()),"duplicate encoding {}",name);
 let p=x86_decode::decode(Mode::X64,0,&b).unwrap();assert_eq!(p.stop,Stop::Complete,"{}",name);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),1);
 let i=&p.instructions[0];assert_eq!(i.bytes,b);assert_eq!(mnemonic(i.op.clone()),name);assert_eq!(i.avx_feature(),Some(CpuFeature::Avx512Fp16));assert_eq!(i.avx512_requirements().unwrap().extension,CpuFeature::Avx512Fp16);
 }
}
#[test]fn consolidated_stream_boundaries(){
 let c=corpus();let mut b=Vec::new();for (_,bytes) in &c{b.extend_from_slice(bytes);}
 let p=x86_decode::decode(Mode::X64,0x1000,&b).unwrap();assert_eq!(p.stop,Stop::Complete);assert_eq!(p.consumed,b.len());assert_eq!(p.instructions.len(),c.len());
 let mut offset=0;for (i,(name,bytes)) in p.instructions.iter().zip(c){assert_eq!(i.address,0x1000+offset as u64);assert_eq!(i.bytes,bytes);assert_eq!(mnemonic(i.op.clone()),name);offset+=bytes.len();}
}
#[test]fn all_canonical_prefixes_truncate_without_guessing(){
 for (name,b) in corpus(){for n in 1..b.len(){let p=x86_decode::decode(Mode::X64,0,&b[..n]).unwrap();assert_eq!(p.stop,Stop::Truncated{offset:0},"{} at {}",name,n);assert_eq!(p.consumed,0);}}
}
