//! Pure bounded IR expression evaluator. No binary execution or memory access.
//! Arithmetic is modulo 2^width; shifts saturate, rotations reduce modulo width.
//! Unknowns are conservative and never implicitly become zero.
use crate::ir::{Arena,Binary,Extend,Op,Shift,Type,Unary,ValueId,Width};
use std::collections::BTreeMap;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Bits{width:Width,bytes:Vec<u8>}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Value{Bits(Bits),Bool(bool),Unknown(Type)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error{Encoding,Type,Reference,Budget}
pub const MAX_WORK:u64=16_777_216;
impl Bits{
    pub fn new(width:Width,bytes:Vec<u8>)->Result<Self,Error>{
        let n=usize::from(width.bits());
        if bytes.len()!=n.div_ceil(8)||(n%8!=0&&bytes.last().copied().unwrap_or(0)>>(n%8)!=0){return Err(Error::Encoding)}
        Ok(Self{width,bytes})
    }
    pub fn width(&self)->Width{self.width}
    pub fn bytes(&self)->&[u8]{&self.bytes}
    fn zero(width:Width)->Self{Self{width,bytes:vec![0;usize::from(width.bits()).div_ceil(8)]}}
    fn bit(&self,n:usize)->bool{self.bytes[n/8]&(1<<(n%8))!=0}
    fn set(&mut self,n:usize,v:bool){if v{self.bytes[n/8]|=1<<(n%8)}}
    fn trim(&mut self){
        let rem=self.width.bits()%8;
        if rem!=0{if let Some(b)=self.bytes.last_mut(){*b&=(1u8<<rem)-1;}}
    }
    fn add(&self,b:&Self)->Self{
        let mut out=Self::zero(self.width);let mut carry=0u16;
        for i in 0..out.bytes.len(){let v=u16::from(self.bytes[i])+u16::from(b.bytes[i])+carry;out.bytes[i]=v as u8;carry=v>>8;}
        out.trim();out
    }
    fn not(&self)->Self{let mut out=self.clone();for b in &mut out.bytes{*b=!*b;}out.trim();out}
    fn neg(&self)->Self{let mut one=Self::zero(self.width);one.bytes[0]=1;self.not().add(&one)}
    fn mul(&self,b:&Self)->Self{
        let mut out=Self::zero(self.width);let n=out.bytes.len();
        for i in 0..n{
            let mut carry=0u32;
            for j in 0..n-i{
                let v=u32::from(out.bytes[i+j])+u32::from(self.bytes[i])*u32::from(b.bytes[j])+carry;
                out.bytes[i+j]=v as u8;carry=v>>8;
            }
        }out.trim();out
    }
    fn bitwise(&self,b:&Self,op:Binary)->Self{
        let mut out=Self::zero(self.width);
        for ((v,a),b) in out.bytes.iter_mut().zip(&self.bytes).zip(&b.bytes){
            *v=match op{Binary::And=>*a&*b,Binary::Or=>*a|*b,Binary::Xor=>*a^*b,_=>unreachable!()};
        }out
    }
    fn shift(&self,op:Shift,amount:u16)->Self{
        let n=usize::from(self.width.bits());let k=usize::from(amount);let mut out=Self::zero(self.width);
        for i in 0..n{
            let v=match op{
                Shift::Left=>i.checked_sub(k).is_some_and(|j|self.bit(j)),
                Shift::LogicalRight=>i+k<n&&self.bit(i+k),
                Shift::ArithmeticRight=>self.bit((i+k).min(n-1)),
                Shift::RotateLeft=>self.bit((i+n-k%n)%n),
                Shift::RotateRight=>self.bit((i+k%n)%n),
            };out.set(i,v);
        }out
    }
    fn extract(&self,low:u16,width:Width)->Self{
        let mut out=Self::zero(width);
        for i in 0..usize::from(width.bits()){out.set(i,self.bit(usize::from(low)+i));}out
    }
    fn extend(&self,kind:Extend,width:Width)->Self{
        let mut out=Self::zero(width);let n=usize::from(self.width.bits());
        for i in 0..usize::from(width.bits()){
            out.set(i,if i<n{self.bit(i)}else{kind==Extend::Sign&&self.bit(n-1)});
        }out
    }
    fn concat(high:&Self,low:&Self,width:Width)->Self{
        let mut out=Self::zero(width);let n=usize::from(low.width.bits());
        for i in 0..n{out.set(i,low.bit(i));}
        for i in 0..usize::from(high.width.bits()){out.set(n+i,high.bit(i));}out
    }
}
impl Value{
    pub fn ty(&self)->Type{match self{Self::Bits(b)=>Type::Bits(b.width),Self::Bool(_)=>Type::Bool,Self::Unknown(t)=>*t}}
}
fn value(values:&[Value],id:ValueId)->Result<&Value,Error>{values.get(id.index() as usize).ok_or(Error::Reference)}
fn width(ty:Type)->Result<Width,Error>{match ty{Type::Bits(w)=>Ok(w),_=>Err(Error::Type)}}
fn binary(op:Binary,l:&Value,r:&Value,ty:Type)->Value{
    if let (Value::Bits(a),Value::Bits(b))=(l,r){
        return match op{
            Binary::Eq=>Value::Bool(a==b),
            Binary::Ult=>Value::Bool(a.bytes.iter().rev().cmp(b.bytes.iter().rev()).is_lt()),
            Binary::Add=>Value::Bits(a.add(b)),
            Binary::Sub=>Value::Bits(a.add(&b.neg())),
            Binary::Mul=>Value::Bits(a.mul(b)),
            Binary::And|Binary::Or|Binary::Xor=>Value::Bits(a.bitwise(b,op)),
        }
    }
    if let (Value::Bool(a),Value::Bool(b))=(l,r){if op==Binary::Eq{return Value::Bool(a==b)}}
    Value::Unknown(ty)
}
/// Evaluate in insertion order, with no recursion. A missing input is unknown.
/// Work is charged before each node, with a conservative quadratic multiply
/// charge. No partial results escape on budget or type failure.
pub fn evaluate(arena:&Arena,inputs:&BTreeMap<u32,Value>,mut work:u64)->Result<Vec<Value>,Error>{
    if work>MAX_WORK{return Err(Error::Budget)}
    let mut values=Vec::with_capacity(arena.nodes().len());
    for node in arena.nodes(){
        // Upper bound for <=512-bit operations, including comparison nodes.
        let charge=if matches!(&node.op,Op::Binary{op:Binary::Mul,..}){4097}else{513};
        work=work.checked_sub(charge).ok_or(Error::Budget)?;
        let get=|id|value(&values,id);
        let unknown=||Value::Unknown(node.ty);
        let v=match &node.op{
            Op::Input{slot,ty}=>match inputs.get(slot){
                Some(v) if v.ty()==*ty=>v.clone(),Some(_)=>return Err(Error::Type),None=>unknown(),
            },
            Op::Constant{width,little_endian}=>Value::Bits(Bits::new(*width,little_endian.clone())?),
            Op::Boolean(v)=>Value::Bool(*v),
            Op::Unknown(_)=>unknown(),
            Op::Binary{op,left,right}=>binary(*op,get(*left)?,get(*right)?,node.ty),
            Op::Unary{op,value}=>match get(*value)?{
                Value::Bits(b)=>Value::Bits(match op{Unary::Not=>b.not(),Unary::Neg=>b.neg()}),_=>unknown(),
            },
            Op::Shift{op,value,amount}=>match get(*value)?{
                Value::Bits(b)=>Value::Bits(b.shift(*op,*amount)),_=>unknown(),
            },
            Op::Extract{value,low,width}=>match get(*value)?{
                Value::Bits(b)=>Value::Bits(b.extract(*low,*width)),_=>unknown(),
            },
            Op::Extend{kind,value,width}=>match get(*value)?{
                Value::Bits(b)=>Value::Bits(b.extend(*kind,*width)),_=>unknown(),
            },
            Op::Concat{high,low}=>match (get(*high)?,get(*low)?){
                (Value::Bits(h),Value::Bits(l))=>Value::Bits(Bits::concat(h,l,width(node.ty)?)),_=>unknown(),
            },
            Op::Select{condition,yes,no}=>match get(*condition)?{
                Value::Bool(true)=>get(*yes)?.clone(),
                Value::Bool(false)=>get(*no)?.clone(),
                _=>unknown(),
            },
        };
        if v.ty()!=node.ty{return Err(Error::Type)}
        values.push(v);
    }Ok(values)
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::ir::{self,Op};
    fn w(n:u16)->Width{Width::new(n).unwrap()}
    fn bits(n:u16,v:u64)->Bits{Bits::new(w(n),v.to_le_bytes()[..usize::from(n).div_ceil(8)].to_vec()).unwrap()}
    fn add(a:&mut Arena,op:Op)->ValueId{a.append(op,None).unwrap()}
    fn c(a:&mut Arena,n:u16,v:u64)->ValueId{add(a,Op::Constant{width:w(n),little_endian:bits(n,v).bytes})}
    #[test]fn exhaustive_small_arithmetic(){
        for n in 1..=5u16{
            let mask=(1u64<<n)-1;
            for a in 0..=mask{for b in 0..=mask{
                let x=bits(n,a);let y=bits(n,b);
                assert_eq!(x.add(&y),bits(n,(a+b)&mask));
                assert_eq!(x.add(&y.neg()),bits(n,a.wrapping_sub(b)&mask));
                assert_eq!(x.mul(&y),bits(n,a*b&mask));
            }}
        }
    }
    #[test]fn full_width_overflow(){
        let ones=Bits::new(w(512),vec![255;64]).unwrap();
        let mut one=Bits::zero(w(512));one.bytes[0]=1;
        assert_eq!(ones.add(&one),Bits::zero(w(512)));
        assert_eq!(ones.mul(&ones),one);
        assert_eq!(ones.neg(),one);
    }
    #[test]fn shift_and_rotate_edges(){
        let b=bits(5,0b10001);
        assert_eq!(b.shift(Shift::Left,5),bits(5,0));
        assert_eq!(b.shift(Shift::LogicalRight,u16::MAX),bits(5,0));
        assert_eq!(b.shift(Shift::ArithmeticRight,5),bits(5,31));
        assert_eq!(b.shift(Shift::RotateLeft,1),bits(5,3));
        assert_eq!(b.shift(Shift::RotateRight,6),bits(5,24));
    }
    #[test]fn concat_extract_extend_and_unary(){
        let mut a=Arena::new(8).unwrap();
        let hi=c(&mut a,3,5);let lo=c(&mut a,5,19);
        let joined=add(&mut a,Op::Concat{high:hi,low:lo});
        let ext=add(&mut a,Op::Extract{value:joined,low:5,width:w(3)});
        let sign=add(&mut a,Op::Extend{kind:Extend::Sign,value:ext,width:w(9)});
        let neg=add(&mut a,Op::Unary{op:Unary::Neg,value:sign});
        let v=evaluate(&a,&BTreeMap::new(),MAX_WORK).unwrap();
        for (id,n,expected) in [(joined,8,179),(ext,3,5),(sign,9,509),(neg,9,3)]{
            assert_eq!(v[id.index() as usize],Value::Bits(bits(n,expected)));
        }
    }
    #[test]fn input_and_unknown(){
        let mut a=Arena::new(8).unwrap();
        let x=add(&mut a,Op::Input{slot:7,ty:Type::Bits(w(8))});
        let y=c(&mut a,8,1);let p=add(&mut a,Op::Boolean(false));
        let z=add(&mut a,Op::Select{condition:p,yes:x,no:y});
        let r=add(&mut a,Op::Binary{op:Binary::Add,left:x,right:y});
        let mut m=BTreeMap::new();
        let v=evaluate(&a,&m,MAX_WORK).unwrap();
        assert_eq!(v[z.index() as usize],Value::Bits(bits(8,1)));
        assert_eq!(v[r.index() as usize],Value::Unknown(Type::Bits(w(8))));
        m.insert(7,Value::Bits(bits(8,255)));
        assert_eq!(evaluate(&a,&m,MAX_WORK).unwrap()[r.index() as usize],Value::Bits(bits(8,0)));
        m.insert(7,Value::Bool(true));assert_eq!(evaluate(&a,&m,MAX_WORK),Err(Error::Type));
    }
    #[test]fn invalid_types_width_and_budget(){
        let mut a=Arena::new(8).unwrap();
        let p=add(&mut a,Op::Boolean(true));let x=add(&mut a,Op::Unknown(Type::Bits(w(512))));
        assert_eq!(a.append(Op::Unary{op:Unary::Not,value:p},None),Err(ir::Error::Type));
        assert_eq!(a.append(Op::Concat{high:x,low:x},None),Err(ir::Error::Width));
        assert_eq!(evaluate(&a,&BTreeMap::new(),512),Err(Error::Budget));
        assert_eq!(evaluate(&a,&BTreeMap::new(),MAX_WORK+1),Err(Error::Budget));
        assert_eq!(Bits::new(w(3),vec![8]),Err(Error::Encoding));
    }
    #[test]fn predicates_and_bitwise(){
        let mut a=Arena::new(8).unwrap();let x=c(&mut a,8,0x55);let y=c(&mut a,8,0xaa);
        let mut ids=Vec::new();
        for op in [Binary::And,Binary::Or,Binary::Xor,Binary::Eq,Binary::Ult]{
            ids.push(add(&mut a,Op::Binary{op,left:x,right:y}));
        }
        let v=evaluate(&a,&BTreeMap::new(),MAX_WORK).unwrap();
        let expected=[Value::Bits(bits(8,0)),Value::Bits(bits(8,255)),Value::Bits(bits(8,255)),Value::Bool(false),Value::Bool(true)];
        for (id,e) in ids.into_iter().zip(expected){assert_eq!(v[id.index() as usize],e);}
    }
}
