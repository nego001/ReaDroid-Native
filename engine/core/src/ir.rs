//! Typed, bounded, architecture-neutral IR. Construction validates types;
//! this layer does not lift instructions, execute effects or infer semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Width(u16);
impl Width {
    pub fn new(bits:u16)->Result<Self,Error>{
        if (1..=512).contains(&bits){Ok(Self(bits))}else{Err(Error::Width)}
    }
    pub fn bits(self)->u16{self.0}
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type { Bits(Width), Bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueId(u32);
impl ValueId { pub fn index(self)->u32{self.0} }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary { Add, Sub, Mul, And, Or, Xor, Eq, Ult }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extend { Zero, Sign }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary { Not, Neg }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift { Left, LogicalRight, ArithmeticRight, RotateLeft, RotateRight }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Input { slot:u32, ty:Type },
    Constant { width:Width, little_endian:Vec<u8> },
    Boolean(bool),
    Unknown(Type),
    Binary { op:Binary, left:ValueId, right:ValueId },
    Extract { value:ValueId, low:u16, width:Width },
    Extend { kind:Extend, value:ValueId, width:Width },
    Select { condition:ValueId, yes:ValueId, no:ValueId },
    Unary { op:Unary, value:ValueId },
    Shift { op:Shift, value:ValueId, amount:u16 },
    Concat { high:ValueId, low:ValueId },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node { pub op:Op, pub ty:Type, pub source:Option<u64> }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Width, Budget, Reference, Type, Constant, Range }
pub const MAX_NODES:usize=65_536;
#[derive(Debug)]
pub struct Arena { nodes:Vec<Node>, limit:usize }
impl Arena {
    pub fn new(limit:usize)->Result<Self,Error>{
        if limit>MAX_NODES{return Err(Error::Budget)}
        Ok(Self{nodes:Vec::new(),limit})
    }
    pub fn nodes(&self)->&[Node]{&self.nodes}
    pub fn get(&self,id:ValueId)->Result<&Node,Error>{
        self.nodes.get(id.0 as usize).ok_or(Error::Reference)
    }
    fn ty(&self,id:ValueId)->Result<Type,Error>{Ok(self.get(id)?.ty)}
    fn bits(&self,id:ValueId)->Result<Width,Error>{
        match self.ty(id)?{Type::Bits(w)=>Ok(w),_=>Err(Error::Type)}
    }
    pub fn append(&mut self,op:Op,source:Option<u64>)->Result<ValueId,Error>{
        if self.nodes.len()>=self.limit{return Err(Error::Budget)}
        let ty=match &op {
            Op::Input{ty,..}|Op::Unknown(ty)=>*ty,
            Op::Boolean(_)=>Type::Bool,
            Op::Constant{width,little_endian}=>{
                let n=usize::from(width.bits());
                if little_endian.len()!=n.div_ceil(8){return Err(Error::Constant)}
                let rem=n%8;
                if rem!=0 && little_endian.last().copied().unwrap_or(0)>>rem!=0 {
                    return Err(Error::Constant)
                }
                Type::Bits(*width)
            },
            Op::Binary{op,left,right}=>{
                let l=self.ty(*left)?;
                let r=self.ty(*right)?;
                if l!=r{return Err(Error::Type)}
                match op {
                    Binary::Eq=>Type::Bool,
                    Binary::Ult=>{self.bits(*left)?;Type::Bool},
                    _=>{self.bits(*left)?;l}
                }
            },
            Op::Extract{value,low,width}=>{
                let original=self.bits(*value)?.bits();
                if u32::from(*low)+u32::from(width.bits())>u32::from(original){
                    return Err(Error::Range)
                }
                Type::Bits(*width)
            },
            Op::Extend{value,width,..}=>{
                if width.bits()<=self.bits(*value)?.bits(){return Err(Error::Range)}
                Type::Bits(*width)
            },
            Op::Unary{value,..}|Op::Shift{value,..}=>Type::Bits(self.bits(*value)?),
            Op::Concat{high,low}=>{
                let bits=self.bits(*high)?.bits()+self.bits(*low)?.bits();
                Type::Bits(Width::new(bits)?)
            },
            Op::Select{condition,yes,no}=>{
                if self.ty(*condition)?!=Type::Bool{return Err(Error::Type)}
                let ty=self.ty(*yes)?;
                if ty!=self.ty(*no)?{return Err(Error::Type)}
                ty
            }
        };
        let id=ValueId(self.nodes.len() as u32);
        self.nodes.push(Node{op,ty,source});
        Ok(id)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn w(n:u16)->Width{Width::new(n).unwrap()}
    fn input(a:&mut Arena,n:u16)->ValueId{
        a.append(Op::Input{slot:0,ty:Type::Bits(w(n))},Some(0x1000)).unwrap()
    }
    #[test] fn width_bounds(){
        assert_eq!(Width::new(0),Err(Error::Width));
        assert_eq!(Width::new(513),Err(Error::Width));
        for n in 1..=512{assert_eq!(w(n).bits(),n)}
    }
    #[test] fn constants_canonical(){
        let mut a=Arena::new(10).unwrap();
        for n in 1..=512{
            let mut b=Arena::new(2).unwrap();
            let bytes=vec![0;usize::from(n).div_ceil(8)];
            assert!(b.append(Op::Constant{width:w(n),little_endian:bytes},None).is_ok());
        }
        for bytes in [vec![],vec![0,0,0],vec![0,2]]{
            assert_eq!(a.append(Op::Constant{width:w(9),little_endian:bytes},None),Err(Error::Constant));
        }
        assert!(a.nodes().is_empty());
    }
    #[test] fn binary_and_predicate(){
        let mut a=Arena::new(8).unwrap();
        let x=input(&mut a,32);let y=input(&mut a,32);let z=input(&mut a,64);
        let v=a.append(Op::Binary{op:Binary::Add,left:x,right:y},Some(0x1010)).unwrap();
        assert_eq!(a.get(v).unwrap().ty,Type::Bits(w(32)));
        assert_eq!(a.get(v).unwrap().source,Some(0x1010));
        let p=a.append(Op::Binary{op:Binary::Ult,left:x,right:y},None).unwrap();
        assert_eq!(a.get(p).unwrap().ty,Type::Bool);
        assert_eq!(a.append(Op::Binary{op:Binary::Add,left:x,right:z},None),Err(Error::Type));
        assert_eq!(a.append(Op::Binary{op:Binary::Add,left:p,right:p},None),Err(Error::Type));
    }
    #[test] fn partial_register_ranges(){
        let mut a=Arena::new(8).unwrap();let x=input(&mut a,64);
        let hi=a.append(Op::Extract{value:x,low:8,width:w(8)},None).unwrap();
        assert_eq!(a.get(hi).unwrap().ty,Type::Bits(w(8)));
        assert_eq!(a.append(Op::Extract{value:x,low:u16::MAX,width:w(8)},None),Err(Error::Range));
        let ext=a.append(Op::Extend{kind:Extend::Zero,value:hi,width:w(64)},None).unwrap();
        assert_eq!(a.get(ext).unwrap().ty,Type::Bits(w(64)));
        assert_eq!(a.append(Op::Extend{kind:Extend::Sign,value:x,width:w(32)},None),Err(Error::Range));
    }
    #[test] fn select_and_unknown(){
        let mut a=Arena::new(8).unwrap();let x=input(&mut a,16);
        let u=a.append(Op::Unknown(Type::Bits(w(16))),None).unwrap();
        let p=a.append(Op::Boolean(false),None).unwrap();
        assert!(a.append(Op::Select{condition:p,yes:x,no:u},None).is_ok());
        assert_eq!(a.append(Op::Select{condition:x,yes:x,no:u},None),Err(Error::Type));
        assert_eq!(a.append(Op::Select{condition:p,yes:x,no:p},None),Err(Error::Type));
    }
    #[test] fn budget_and_invalid_reference_are_atomic(){
        assert!(matches!(Arena::new(MAX_NODES+1),Err(Error::Budget)));
        let mut a=Arena::new(1).unwrap();
        assert_eq!(a.append(Op::Extract{value:ValueId(0),low:0,width:w(1)},None),Err(Error::Reference));
        assert!(a.nodes().is_empty());
        let x=input(&mut a,8);assert_eq!(x.index(),0);
        assert_eq!(a.append(Op::Boolean(true),None),Err(Error::Budget));
        assert_eq!(a.nodes().len(),1);
    }
}
