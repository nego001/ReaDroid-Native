//! Bounded, typed expression rewriting; no mutation of original arena.
//! Rules preserve concrete bitvector semantics. Unknown is not poison, and
//! self-cancellation is restricted to stable explicit inputs, not opaque nodes.
//! Original-to-new mapping preserves source attribution; no dead-code removal.
use crate::{ir::{self,Arena,Binary,Op,Shift,Type,Unary,ValueId,Width},ir_eval as ev};
use std::collections::BTreeMap;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Ir(ir::Error),Eval(ev::Error),Invariant,Budget}
impl From<ir::Error> for Error{fn from(e:ir::Error)->Self{Self::Ir(e)}}
impl From<ev::Error> for Error{fn from(e:ev::Error)->Self{Self::Eval(e)}}
pub const MAX_WORK:u64=16_777_216;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Rule{Unchanged,ConstantFold,Identity,Annihilator,SelfCancel,DoubleUnary,Select,Extract,Rotate,CombineAdd}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Mapping{pub value:ValueId,pub source:Option<u64>,pub rule:Rule}
#[derive(Debug)]
pub struct ResultArena{pub arena:Arena,pub mapping:Vec<Mapping>}
fn charge(work:&mut u64,n:u64)->Result<(),Error>{*work=work.checked_sub(n).ok_or(Error::Budget)?;Ok(())}
fn map_op(op:&Op,mut f:impl FnMut(ValueId)->Result<ValueId,Error>)->Result<Op,Error>{
    Ok(match op{
        Op::Binary{op,left,right}=>Op::Binary{op:*op,left:f(*left)?,right:f(*right)?},
        Op::Unary{op,value}=>Op::Unary{op:*op,value:f(*value)?},
        Op::Shift{op,value,amount}=>Op::Shift{op:*op,value:f(*value)?,amount:*amount},
        Op::Extract{value,low,width}=>Op::Extract{value:f(*value)?,low:*low,width:*width},
        Op::Extend{kind,value,width}=>Op::Extend{kind:*kind,value:f(*value)?,width:*width},
        Op::Concat{high,low}=>Op::Concat{high:f(*high)?,low:f(*low)?},
        Op::Select{condition,yes,no}=>Op::Select{condition:f(*condition)?,yes:f(*yes)?,no:f(*no)?},
        other=>other.clone(),
    })
}
fn literal(op:&Op)->bool{matches!(op,Op::Constant{..}|Op::Boolean(_))}
fn is_num(a:&Arena,id:ValueId,n:u8)->bool{
    matches!(a.get(id).map(|v|&v.op),Ok(Op::Constant{little_endian,..})
        if little_endian.first()==Some(&n)&&little_endian.iter().skip(1).all(|v|*v==0))
}
fn zero(ty:Type)->Result<Op,Error>{
    match ty{Type::Bits(width)=>Ok(Op::Constant{width,little_endian:vec![0;usize::from(width.bits()).div_ceil(8)]}),_=>Err(Error::Invariant)}
}
fn bit_width(ty:Type)->Result<Width,Error>{match ty{Type::Bits(w)=>Ok(w),_=>Err(Error::Invariant)}}
fn stable_input(a:&Arena,id:ValueId)->bool{matches!(a.get(id).map(|v|&v.op),Ok(Op::Input{..}))}
/// Fold only literal operands; use the same validated evaluator on a tiny
/// isolated arena rather than reimplementing 512-bit arithmetic.
fn fold(a:&Arena,op:&Op,work:&mut u64)->Result<Option<Op>,Error>{
    if matches!(op,Op::Input{..}|Op::Unknown(_)|Op::Constant{..}|Op::Boolean(_)){return Ok(None)}
    let mut all=true;
    map_op(op,|id|{if !literal(&a.get(id)?.op){all=false;}Ok(id)})?;
    if !all{return Ok(None)}
    let mut tiny=Arena::new(4)?;
    let mapped=map_op(op,|id|Ok(tiny.append(a.get(id)?.op.clone(),None)?))?;
    let id=tiny.append(mapped,None)?;
    let cost=tiny.nodes().iter().map(|n|if matches!(&n.op,Op::Binary{op:Binary::Mul,..}){4097u64}else{513u64}).sum();
    charge(work,cost)?;
    let result=ev::evaluate(&tiny,&BTreeMap::new(),cost)?;
    Ok(Some(match result.get(id.index() as usize).ok_or(Error::Invariant)?{
        ev::Value::Bits(b)=>Op::Constant{width:b.width(),little_endian:b.bytes().to_vec()},
        ev::Value::Bool(v)=>Op::Boolean(*v),ev::Value::Unknown(_)=>return Err(Error::Invariant),
    }))
}
fn rewrite(a:&mut Arena,op:Op,ty:Type,source:Option<u64>,work:&mut u64)->Result<(ValueId,Rule),Error>{
    if let Some(c)=fold(a,&op,work)?{return Ok((a.append(c,source)?,Rule::ConstantFold))}
    match &op{
        Op::Binary{op:k,left,right}=>{
            let (l,r)=(*left,*right);
            let l0=is_num(a,l,0);let r0=is_num(a,r,0);
            let l1=is_num(a,l,1);let r1=is_num(a,r,1);
            let alias=match k{
                Binary::Add|Binary::Or|Binary::Xor if l0=>Some(r),
                Binary::Add|Binary::Or|Binary::Xor|Binary::Sub if r0=>Some(l),
                Binary::Mul if l1=>Some(r),Binary::Mul if r1=>Some(l),
                Binary::And|Binary::Or if l==r&&stable_input(a,l)=>Some(l),
                _=>None,
            };
            if let Some(v)=alias{return Ok((v,Rule::Identity))}
            if matches!(k,Binary::Mul|Binary::And)&&(l0||r0){
                return Ok((a.append(zero(ty)?,source)?,Rule::Annihilator))
            }
            if l==r&&stable_input(a,l){
                let c=match k{Binary::Sub|Binary::Xor=>Some(zero(ty)?),
                    Binary::Eq=>Some(Op::Boolean(true)),Binary::Ult=>Some(Op::Boolean(false)),_=>None};
                if let Some(c)=c{return Ok((a.append(c,source)?,Rule::SelfCancel))}
            }
            if *k==Binary::Add&&literal(&a.get(r)?.op){
                if let Op::Binary{op:Binary::Add,left:base,right:inner}=&a.get(l)?.op{
                    let (base,inner)=(*base,*inner);
                    if let Some(c)=fold(a,&Op::Binary{op:Binary::Add,left:inner,right:r},work)?{
                        let constant=a.append(c,source)?;
                        if is_num(a,constant,0){return Ok((base,Rule::CombineAdd))}
                        return Ok((a.append(Op::Binary{op:Binary::Add,left:base,right:constant},source)?,Rule::CombineAdd))
                    }
                }
            }
        },
        Op::Unary{op:k,value}=>{
            if let Op::Unary{op:inner,value:base}=&a.get(*value)?.op{
                if inner==k{return Ok((*base,Rule::DoubleUnary))}
            }
        },
        Op::Shift{op:k,value,amount}=>{
            let w=bit_width(ty)?.bits();
            if *amount==0||matches!(k,Shift::RotateLeft|Shift::RotateRight)&&*amount%w==0{
                return Ok((*value,Rule::Identity))
            }
            if matches!(k,Shift::RotateLeft|Shift::RotateRight)&&*amount>=w{
                return Ok((a.append(Op::Shift{op:*k,value:*value,amount:*amount%w},source)?,Rule::Rotate))
            }
        },
        Op::Select{condition,yes,no}=>{
            match &a.get(*condition)?.op{
                Op::Boolean(v)=>return Ok((if *v{*yes}else{*no},Rule::Select)),
                _ if yes==no=>return Ok((*yes,Rule::Select)),
                _=>{},
            }
        },
        Op::Extract{value,low,width}=>{
            if *low==0&&a.get(*value)?.ty==ty{return Ok((*value,Rule::Extract))}
            if let Op::Extract{value:base,low:offset,..}=&a.get(*value)?.op{
                let (base,offset)=(*base,*offset);
                let total=offset.checked_add(*low).ok_or(Error::Invariant)?;
                return Ok((a.append(Op::Extract{value:base,low:total,width:*width},source)?,Rule::Extract))
            }
        },
        _=>{},
    }
    Ok((a.append(op,source)?,Rule::Unchanged))
}
/// One forward pass, bounded by original node count, output capacity and
/// literal-evaluation work. No partial arena escapes on failure.
pub fn simplify(input:&Arena,limit:usize,mut work:u64)->Result<ResultArena,Error>{
    if work>MAX_WORK{return Err(Error::Budget)}
    let mut arena=Arena::new(limit)?;
    let mut mapping:Vec<Mapping>=Vec::with_capacity(input.nodes().len());
    for node in input.nodes(){
        charge(&mut work,1)?;
        let op=map_op(&node.op,|id|mapping.get(id.index() as usize).map(|v|v.value).ok_or(Error::Invariant))?;
        let (value,rule)=rewrite(&mut arena,op,node.ty,node.source,&mut work)?;
        if arena.get(value)?.ty!=node.ty{return Err(Error::Invariant)}
        mapping.push(Mapping{value,source:node.source,rule});
    }
    Ok(ResultArena{arena,mapping})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(n:u16)->Width{Width::new(n).unwrap()}
    fn app(a:&mut Arena,op:Op)->ValueId{a.append(op,Some(0x1000)).unwrap()}
    fn c(a:&mut Arena,v:u8)->ValueId{app(a,Op::Constant{width:w(8),little_endian:vec![v]})}
    fn b(a:&mut Arena,op:Binary,left:ValueId,right:ValueId)->ValueId{app(a,Op::Binary{op,left,right})}
    #[test]fn identities_and_concrete_equivalence(){
        let mut a=Arena::new(24).unwrap();
        let x=app(&mut a,Op::Input{slot:0,ty:Type::Bits(w(8))});
        let zero=c(&mut a,0);let one=c(&mut a,1);let five=c(&mut a,5);let ten=c(&mut a,10);
        let id=b(&mut a,Binary::Add,x,zero);let mul=b(&mut a,Binary::Mul,x,one);
        let cancel=b(&mut a,Binary::Xor,x,x);let annihilate=b(&mut a,Binary::And,x,zero);
        let inner=b(&mut a,Binary::Add,x,five);let combined=b(&mut a,Binary::Add,inner,ten);
        let not=app(&mut a,Op::Unary{op:Unary::Not,value:x});
        let double=app(&mut a,Op::Unary{op:Unary::Not,value:not});
        let out=simplify(&a,24,MAX_WORK).unwrap();
        for (i,rule) in [(id,Rule::Identity),(mul,Rule::Identity),(cancel,Rule::SelfCancel),
            (annihilate,Rule::Annihilator),(combined,Rule::CombineAdd),(double,Rule::DoubleUnary)]{
            assert_eq!(out.mapping[i.index() as usize].rule,rule);
        }
        for v in 0..=255u8{
            let inputs=BTreeMap::from([(0,ev::Value::Bits(ev::Bits::new(w(8),vec![v]).unwrap()))]);
            let original=ev::evaluate(&a,&inputs,ev::MAX_WORK).unwrap();
            let simplified=ev::evaluate(&out.arena,&inputs,ev::MAX_WORK).unwrap();
            for (i,m) in out.mapping.iter().enumerate(){assert_eq!(original[i],simplified[m.value.index() as usize]);}
        }
    }
    #[test]fn full_width_constant_fold(){
        let mut a=Arena::new(4).unwrap();
        let all=app(&mut a,Op::Constant{width:w(512),little_endian:vec![255;64]});
        let mut one=vec![0;64];one[0]=1;
        let one=app(&mut a,Op::Constant{width:w(512),little_endian:one});
        let sum=b(&mut a,Binary::Add,all,one);
        let out=simplify(&a,4,MAX_WORK).unwrap();
        let m=out.mapping[sum.index() as usize];
        assert_eq!(m.rule,Rule::ConstantFold);
        assert!(matches!(&out.arena.get(m.value).unwrap().op,Op::Constant{little_endian,..} if little_endian==&vec![0;64]));
    }
    #[test]fn unknown_self_cancellation_is_not_assumed(){
        let mut a=Arena::new(4).unwrap();let x=app(&mut a,Op::Unknown(Type::Bits(w(8))));
        let y=b(&mut a,Binary::Xor,x,x);let out=simplify(&a,4,MAX_WORK).unwrap();
        assert_eq!(out.mapping[y.index() as usize].rule,Rule::Unchanged);
        let v=ev::evaluate(&out.arena,&BTreeMap::new(),ev::MAX_WORK).unwrap();
        assert_eq!(v[out.mapping[y.index() as usize].value.index() as usize],ev::Value::Unknown(Type::Bits(w(8))));
    }
    #[test]fn select_and_nested_extract(){
        let mut a=Arena::new(8).unwrap();
        let x=app(&mut a,Op::Input{slot:0,ty:Type::Bits(w(32))});
        let y=app(&mut a,Op::Extract{value:x,low:8,width:w(16)});
        let z=app(&mut a,Op::Extract{value:y,low:4,width:w(8)});
        let p=app(&mut a,Op::Boolean(true));let other=c(&mut a,0);
        let q=app(&mut a,Op::Select{condition:p,yes:z,no:other});
        let out=simplify(&a,8,MAX_WORK).unwrap();
        assert_eq!(out.mapping[q.index() as usize].value,out.mapping[z.index() as usize].value);
        assert!(matches!(out.arena.get(out.mapping[z.index() as usize].value).unwrap().op,Op::Extract{low:12,..}));
    }
    #[test]fn rotate_normalization_and_budget(){
        let mut a=Arena::new(4).unwrap();let x=app(&mut a,Op::Input{slot:0,ty:Type::Bits(w(8))});
        let y=app(&mut a,Op::Shift{op:Shift::RotateRight,value:x,amount:19});
        let z=app(&mut a,Op::Shift{op:Shift::RotateLeft,value:y,amount:8});
        let out=simplify(&a,4,MAX_WORK).unwrap();
        assert_eq!(out.mapping[y.index() as usize].rule,Rule::Rotate);
        assert_eq!(out.mapping[z.index() as usize].value,out.mapping[y.index() as usize].value);
        assert!(matches!(simplify(&a,4,0),Err(Error::Budget)));
        assert!(matches!(simplify(&a,0,MAX_WORK),Err(Error::Ir(ir::Error::Budget))));
        assert_eq!(out.mapping[z.index() as usize].source,Some(0x1000));
    }
}
