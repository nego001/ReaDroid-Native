//! Evidence-based machine types, not recovered source declarations.
//! Signedness is operation-local; no speculative pointer or floating types.
use crate::{decompiler as d,decompiler_variables as vars,instruction_route::Architecture,ir::{self,Type,ValueId},ir_ssa::Id};
use d::ExpressionKind as E;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Variables(vars::Error),Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Interpretation{RawBits,Boolean,ModularArithmetic,Bitwise,Equality,UnsignedComparison,SignedShift,ZeroExtension,SignExtension,BitSlice,Concatenation,Selection}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ExpressionType{pub ty:Type,pub interpretation:Interpretation,pub source:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct VariableType{pub id:Id,pub storage_bits:u16,pub written_bits:Option<u16>,pub zeroed_mask:u64,pub preserved_mask:u64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct StatementTypes{pub row:usize,pub original:Vec<ExpressionType>,pub reconstructed:Vec<ExpressionType>}
#[derive(Debug)]
pub struct Program{pub variables:vars::Program,pub variable_types:Vec<VariableType>,pub statements:Vec<StatementTypes>}
fn width(t:Type)->Result<u16,Error>{match t{Type::Bits(w)=>Ok(w.bits()),_=>Err(Error::Invariant)}}
pub fn classify(expressions:&[d::Expression])->Result<Vec<ExpressionType>,Error>{
    let mut out=Vec::<ExpressionType>::with_capacity(expressions.len());
    for e in expressions{
        let get=|id:ValueId|out.get(id.index() as usize).map(|t|t.ty).ok_or(Error::Invariant);
        let interpretation=match &e.kind{
            E::Read(b)=>{if width(e.ty)?!=b.slice.mask.count_ones() as u16{return Err(Error::Invariant)} Interpretation::RawBits},
            E::Literal(b)=>{
                let n=usize::from(width(e.ty)?);
                if b.len()!=n.div_ceil(8)||(n%8!=0&&b.last().copied().unwrap_or(0)>>(n%8)!=0){return Err(Error::Invariant)}
                Interpretation::RawBits
            },
            E::Boolean(_)=>{if e.ty!=Type::Bool{return Err(Error::Invariant)} Interpretation::Boolean},
            E::Unknown=>if e.ty==Type::Bool{Interpretation::Boolean}else{Interpretation::RawBits},
            E::Binary{op,left,right}=>{
                let l=get(*left)?;let r=get(*right)?;
                if l!=r{return Err(Error::Invariant)}
                match op{
                    ir::Binary::Eq=>{if e.ty!=Type::Bool{return Err(Error::Invariant)} Interpretation::Equality},
                    ir::Binary::Ult=>{width(l)?;if e.ty!=Type::Bool{return Err(Error::Invariant)} Interpretation::UnsignedComparison},
                    _=>{width(l)?;if e.ty!=l{return Err(Error::Invariant)}
                        if matches!(op,ir::Binary::Add|ir::Binary::Sub|ir::Binary::Mul){Interpretation::ModularArithmetic}else{Interpretation::Bitwise}}
                }
            },
            E::Unary{op,value}=>{
                let t=get(*value)?;width(t)?;if t!=e.ty{return Err(Error::Invariant)}
                if *op==ir::Unary::Neg{Interpretation::ModularArithmetic}else{Interpretation::Bitwise}
            },
            E::Shift{op,value,..}=>{
                let t=get(*value)?;width(t)?;if t!=e.ty{return Err(Error::Invariant)}
                if *op==ir::Shift::ArithmeticRight{Interpretation::SignedShift}else{Interpretation::Bitwise}
            },
            E::Extract{value,low}=>{
                if u32::from(*low)+u32::from(width(e.ty)?)>u32::from(width(get(*value)?)?){return Err(Error::Invariant)}
                Interpretation::BitSlice
            },
            E::Extend{kind,value}=>{
                if width(e.ty)?<=width(get(*value)?)?{return Err(Error::Invariant)}
                if *kind==ir::Extend::Sign{Interpretation::SignExtension}else{Interpretation::ZeroExtension}
            },
            E::Concat{high,low}=>{
                if width(e.ty)?!=width(get(*high)?)?+width(get(*low)?)?{return Err(Error::Invariant)}
                Interpretation::Concatenation
            },
            E::Select{condition,yes,no}=>{
                if get(*condition)?!=Type::Bool||get(*yes)?!=e.ty||get(*no)?!=e.ty{return Err(Error::Invariant)}
                Interpretation::Selection
            },
        };
        out.push(ExpressionType{ty:e.ty,interpretation,source:e.source});
    }
    Ok(out)
}
pub fn infer(arch:Architecture,pc:u64,bytes:&[u8])->Result<Program,Error>{
    let variables=vars::recover(arch,pc,bytes).map_err(Error::Variables)?;
    let mut variable_types=Vec::with_capacity(variables.variables.len());
    for v in &variables.variables{
        let full=match v.storage_bits{32=>0xffffffffu64,64=>u64::MAX,_=>return Err(Error::Invariant)};
        let (written_bits,zeroed_mask,preserved_mask)=match &v.origin{
            vars::Origin::Assignment{slice,previous,..}=>{
                if slice.storage!=v.storage||slice.mask==0||slice.mask&slice.zeroed!=0||slice.affected()&!full!=0{return Err(Error::Invariant)}
                let preserved=full&!slice.affected();
                if previous.is_some()!=(preserved!=0){return Err(Error::Invariant)}
                (Some(slice.mask.count_ones() as u16),slice.zeroed,preserved)
            },
            _=>(None,0,0),
        };
        variable_types.push(VariableType{id:v.id,storage_bits:v.storage_bits,written_bits,zeroed_mask,preserved_mask});
    }
    let ex=&variables.control.expressions;
    if ex.original.statements.len()!=ex.statements.len(){return Err(Error::Invariant)}
    let mut statements=Vec::with_capacity(ex.statements.len());
    for (row,(o,r)) in ex.original.statements.iter().zip(&ex.statements).enumerate(){
        if o.row!=row||r.row!=row||o.address!=r.address{return Err(Error::Invariant)}
        let original=classify(&o.expressions)?;
        let reconstructed=classify(&r.expressions)?;
        if original.iter().chain(&reconstructed).any(|t|t.source!=o.address){return Err(Error::Invariant)}
        for m in &r.mapping{
            if original.get(m.original).ok_or(Error::Invariant)?.ty!=reconstructed.get(m.rebuilt.index() as usize).ok_or(Error::Invariant)?.ty{return Err(Error::Invariant)}
        }
        if let d::StatementKind::Assign{definition,value,target,..}=&o.kind{
            let t=variable_types.get(definition.index()).ok_or(Error::Invariant)?;
            let w=target.mask.count_ones() as u16;
            if t.written_bits!=Some(w)||width(original.get(value.index() as usize).ok_or(Error::Invariant)?.ty)?!=w{return Err(Error::Invariant)}
            let root=r.root.ok_or(Error::Invariant)?;
            if width(reconstructed.get(root.index() as usize).ok_or(Error::Invariant)?.ty)?!=w{return Err(Error::Invariant)}
        }else if r.root.is_some(){return Err(Error::Invariant)}
        statements.push(StatementTypes{row,original,reconstructed});
    }
    Ok(Program{variables,variable_types,statements})
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::ir::{Arena,Op,Width};
    fn bits(n:u16)->Type{Type::Bits(Width::new(n).unwrap())}
    fn typed(ops:Vec<Op>)->Vec<d::Expression>{
        let mut a=Arena::new(ops.len()).unwrap();
        for op in ops{a.append(op,Some(0)).unwrap();}
        a.nodes().iter().map(|n|d::expression(n,&[],0).unwrap()).collect()
    }
    #[test]fn partial_and_zero_extended_register_types(){
        let p=infer(Architecture::X64,0,&[0xb8,1,0,0,0,0xb4,2]).unwrap();
        let rows=&p.variables.control.expressions.original.evidence.rows;
        let a=p.variable_types[rows[0].output.unwrap().index()];
        let b=p.variable_types[rows[1].output.unwrap().index()];
        assert_eq!((a.storage_bits,a.written_bits,a.zeroed_mask,a.preserved_mask),(64,Some(32),0xffffffff00000000,0));
        assert_eq!((b.storage_bits,b.written_bits,b.preserved_mask),(64,Some(8),!0xff00u64));
    }
    #[test]fn arithmetic_type_survives_constant_folding(){
        let p=infer(Architecture::A32,0,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]).unwrap();
        assert!(p.statements[1].original.iter().any(|t|t.interpretation==Interpretation::ModularArithmetic));
        assert!(p.statements[1].reconstructed.iter().all(|t|t.ty==bits(32)));
    }
    #[test]fn opaque_has_no_invented_written_type(){
        let p=infer(Architecture::X64,0,&[0xb8,1,0,0,0,0x01,0xd8]).unwrap();
        for (v,t) in p.variables.variables.iter().zip(&p.variable_types){
            if matches!(&v.origin,vars::Origin::Opaque{..}){assert_eq!(t.written_bits,None);}
        }
        assert!(p.statements[1].original.is_empty());
    }
    #[test]fn bool_is_distinct_from_one_bit(){
        let e=typed(vec![Op::Boolean(true),Op::Unknown(bits(1))]);
        let t=classify(&e).unwrap();
        assert_eq!(t[0].ty,Type::Bool);assert_eq!(t[1].ty,bits(1));
    }
    #[test]fn unsigned_comparison_and_signed_shift_are_local(){
        let mut a=Arena::new(3).unwrap();
        let x=a.append(Op::Unknown(bits(32)),Some(0)).unwrap();
        let y=a.append(Op::Binary{op:ir::Binary::Ult,left:x,right:x},Some(0)).unwrap();
        let z=a.append(Op::Shift{op:ir::Shift::ArithmeticRight,value:x,amount:3},Some(0)).unwrap();
        let e:Vec<_>=a.nodes().iter().map(|n|d::expression(n,&[],0).unwrap()).collect();
        let t=classify(&e).unwrap();
        assert_eq!(t[0].interpretation,Interpretation::RawBits);
        assert_eq!(t[y.index() as usize].interpretation,Interpretation::UnsignedComparison);
        assert_eq!(t[z.index() as usize].interpretation,Interpretation::SignedShift);
    }
    #[test]fn malformed_literal_and_boolean_rejected(){
        for e in [d::Expression{ty:bits(9),source:0,kind:E::Literal(vec![0,2])},
                  d::Expression{ty:bits(1),source:0,kind:E::Boolean(true)}]{
            assert_eq!(classify(&[e]),Err(Error::Invariant));
        }
    }
    #[test]fn wide_type_preserved(){
        let t=classify(&typed(vec![Op::Unknown(bits(512))])).unwrap();
        assert_eq!(t[0].ty,bits(512));
    }
}
