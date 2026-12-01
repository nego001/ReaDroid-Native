//! Read-only decompiler semantic foundation. Candidate windows are not
//! recovered functions. No source-code recovery, execution or memory inference.
use crate::{instruction_route::Architecture,ir::{self,Op,Type,ValueId},ir_ssa::{self,Id,Kind,Binding},ir_lifter::{Coverage,Stop},register_alias::Slice};
pub const MAX_WINDOW:usize=4096;
pub const MAX_EXPRESSIONS:usize=32768;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Ssa(ir_ssa::Error),Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum ExpressionKind{
    Read(Binding),
    Literal(Vec<u8>),
    Boolean(bool),
    Unknown,
    Binary{op:ir::Binary,left:ValueId,right:ValueId},
    Unary{op:ir::Unary,value:ValueId},
    Shift{op:ir::Shift,value:ValueId,amount:u16},
    Extract{value:ValueId,low:u16},
    Extend{kind:ir::Extend,value:ValueId},
    Select{condition:ValueId,yes:ValueId,no:ValueId},
    Concat{high:ValueId,low:ValueId},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Expression{pub ty:Type,pub source:u64,pub kind:ExpressionKind}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum StatementKind{
    Assign{target:Slice,definition:Id,previous:Option<Id>,value:ValueId},
    NoGprEffect,
    Opaque{barrier:bool},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Statement{
    pub row:usize,pub address:u64,pub length:usize,
    pub expressions:Vec<Expression>,pub kind:StatementKind,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Block{pub first_row:usize,pub row_count:usize}
#[derive(Debug)]
pub struct Program{
    pub architecture:Architecture,pub start:u64,pub requested:usize,
    pub consumed:usize,pub stop:Stop,pub open_entries:bool,
    pub blocks:Vec<Block>,pub statements:Vec<Statement>,
    /// Original SSA retained for provenance, graph and definition lookup.
    pub evidence:ir_ssa::Analysis,
}
pub(crate) fn expression(node:&ir::Node,bindings:&[Binding],address:u64)->Result<Expression,Error>{
    if node.source!=Some(address){return Err(Error::Invariant)}
    let kind=match &node.op{
        Op::Input{slot,ty}=>{
            let b=*bindings.get(*slot as usize).ok_or(Error::Invariant)?;
            if *ty!=Type::Bits(ir::Width::new(b.slice.mask.count_ones() as u16).map_err(|_|Error::Invariant)?){return Err(Error::Invariant)}
            ExpressionKind::Read(b)
        },
        Op::Constant{little_endian,..}=>ExpressionKind::Literal(little_endian.clone()),
        Op::Boolean(b)=>ExpressionKind::Boolean(*b),
        Op::Unknown(_)=>ExpressionKind::Unknown,
        Op::Binary{op,left,right}=>ExpressionKind::Binary{op:*op,left:*left,right:*right},
        Op::Unary{op,value}=>ExpressionKind::Unary{op:*op,value:*value},
        Op::Shift{op,value,amount}=>ExpressionKind::Shift{op:*op,value:*value,amount:*amount},
        Op::Extract{value,low,..}=>ExpressionKind::Extract{value:*value,low:*low},
        Op::Extend{kind,value,..}=>ExpressionKind::Extend{kind:*kind,value:*value},
        Op::Select{condition,yes,no}=>ExpressionKind::Select{condition:*condition,yes:*yes,no:*no},
        Op::Concat{high,low}=>ExpressionKind::Concat{high:*high,low:*low},
    };
    Ok(Expression{ty:node.ty,source:address,kind})
}
/// Project only verified GPR semantics. Expression references remain local to
/// a statement; definition IDs refer to the retained candidate-window SSA.
pub fn analyze(arch:Architecture,pc:u64,bytes:&[u8])->Result<Program,Error>{
    if bytes.len()>MAX_WINDOW{return Err(Error::Budget)}
    let a=ir_ssa::analyze(arch,pc,bytes).map_err(Error::Ssa)?;
    if a.rows.len()!=a.lifted.rows.len(){return Err(Error::Invariant)}
    let mut statements=Vec::with_capacity(a.rows.len());let mut total=0usize;
    for (row,(s,l)) in a.rows.iter().zip(&a.lifted.rows).enumerate(){
        total=total.checked_add(l.arena.nodes().len()).ok_or(Error::Budget)?;
        if total>MAX_EXPRESSIONS{return Err(Error::Budget)}
        let kind=match (l.coverage,l.write,s.output){
            (Coverage::GprOnly,Some(w),Some(id)) if !s.barrier=>{
                let d=a.definitions.get(id.index()).ok_or(Error::Invariant)?;
                let Kind::Write{row:r,value,slice,previous}=&d.kind else{return Err(Error::Invariant)};
                if *r!=row||*value!=w.value||*slice!=w.slice||d.storage!=slice.storage{return Err(Error::Invariant)}
                StatementKind::Assign{target:*slice,definition:id,previous:*previous,value:*value}
            },
            (Coverage::NoEffect,None,None) if !s.barrier=>StatementKind::NoGprEffect,
            (Coverage::Opaque,None,None)=>StatementKind::Opaque{barrier:s.barrier},
            _=>return Err(Error::Invariant),
        };
        let expressions=l.arena.nodes().iter().map(|n|expression(n,&s.inputs,l.address)).collect::<Result<Vec<_>,_>>()?;
        statements.push(Statement{row,address:l.address,length:l.length,expressions,kind});
    }
    let blocks=a.graph.analysis.blocks.iter().map(|b|Block{first_row:b.first_row,row_count:b.row_count}).collect();
    Ok(Program{architecture:arch,start:pc,requested:bytes.len(),consumed:a.lifted.consumed,stop:a.lifted.stop,
        open_entries:a.open_entries,blocks,statements,evidence:a})
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::register_alias::Storage;
    #[test]fn real_x64_assignment_and_read(){
        let p=analyze(Architecture::X64,0x1000,&[0xb8,42,0,0,0,0x48,0x89,0xc1]).unwrap();
        assert_eq!(p.statements.len(),2);
        let StatementKind::Assign{target,definition,value,..}=p.statements[0].kind.clone() else{panic!("assignment")};
        assert_eq!(target.storage,Storage::X86(0));
        assert_eq!(target.zeroed,0xffffffff00000000);
        assert_eq!(p.statements[0].expressions[value.index() as usize].kind,ExpressionKind::Literal(vec![42,0,0,0]));
        let ExpressionKind::Read(binding)=p.statements[1].expressions[0].kind.clone() else{panic!("read")};
        assert_eq!(binding.version,definition);
        assert_eq!(p.statements[1].expressions[0].source,0x1005);
    }
    #[test]fn partial_and_opaque_are_explicit(){
        let p=analyze(Architecture::X64,0,&[0xb8,1,0,0,0,0xb4,2,0x01,0xd8,0x48,0x89,0xc1]).unwrap();
        let StatementKind::Assign{target,previous,..}=p.statements[1].kind.clone() else{panic!("assignment")};
        assert_eq!(target.mask,0xff00);assert_eq!(previous,p.evidence.rows[0].output);
        assert_eq!(p.statements[2].kind,StatementKind::Opaque{barrier:true});
        assert!(p.open_entries);
    }
    #[test]fn arm_arithmetic_retains_operands(){
        let p=analyze(Architecture::A32,0,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]).unwrap();
        assert!(p.statements[1].expressions.iter().any(|e|matches!(&e.kind,ExpressionKind::Binary{op:ir::Binary::Add,..})));
    }
    #[test]fn no_effect_and_truncated_prefix(){
        let p=analyze(Architecture::X64,0,&[0x90,0xb8,1]).unwrap();
        assert_eq!(p.stop,Stop::Truncated);assert_eq!(p.consumed,1);
        assert_eq!(p.statements[0].kind,StatementKind::NoGprEffect);
    }
    #[test]fn thumb_does_not_invent_context(){
        let p=analyze(Architecture::Thumb,0,&[0x40,0xf2,1,0]).unwrap();
        assert_eq!(p.statements[0].kind,StatementKind::Opaque{barrier:true});
    }
    #[test]fn input_budget_fails_closed(){
        assert!(matches!(analyze(Architecture::X64,0,&vec![0x90;MAX_WINDOW+1]),Err(Error::Budget)));
    }
}
