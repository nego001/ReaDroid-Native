//! Reconstruct bounded, typed expression DAGs with SSA-proven constants.
//! No speculative inlining, cross-block execution, memory or flag inference.
use crate::{decompiler as d,instruction_route::Architecture,ir::{self,Arena,Op,ValueId},ir_constants as cp,ir_simplify as simp,ir_ssa::Id};
pub const MAX_RECONSTRUCTED:usize=131072;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Foundation(d::Error),Constants(cp::Error),Ir(ir::Error),Simplify(simp::Error),Invariant,Budget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Substitution{pub original:ValueId,pub definition:Id,pub mask:u64,pub value:u64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Mapping{pub original:usize,pub rebuilt:ValueId,pub source:u64,pub rule:simp::Rule}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Statement{
    pub row:usize,pub address:u64,pub root:Option<ValueId>,
    pub expressions:Vec<d::Expression>,pub mapping:Vec<Mapping>,
    pub substitutions:Vec<Substitution>,
}
#[derive(Debug)]
pub struct Program{pub original:d::Program,pub statements:Vec<Statement>}
pub fn reconstruct(arch:Architecture,pc:u64,bytes:&[u8])->Result<Program,Error>{
    let original=d::analyze(arch,pc,bytes).map_err(Error::Foundation)?;
    let constants=cp::analyze(arch,pc,bytes,cp::MAX_WORK).map_err(Error::Constants)?;
    if original.evidence.definitions!=constants.ssa.definitions||
        original.evidence.rows!=constants.ssa.rows||original.evidence.blocks!=constants.ssa.blocks||
        original.evidence.open_entries!=constants.ssa.open_entries{return Err(Error::Invariant)}
    let mut statements=Vec::with_capacity(original.statements.len());let mut total=0usize;
    for (row,statement) in original.statements.iter().enumerate(){
        let source=&original.evidence.lifted.rows[row].arena;
        let bindings=&original.evidence.rows[row].inputs;
        let mut candidate=Arena::new(source.nodes().len()).map_err(Error::Ir)?;
        let mut substitutions=Vec::new();
        for (index,node) in source.nodes().iter().enumerate(){
            let mut op=node.op.clone();
            let mut proof=None;
            if let Op::Input{slot,ty:ir::Type::Bits(width)}=&node.op{
                let binding=bindings.get(*slot as usize).ok_or(Error::Invariant)?;
                let fact=constants.fact(binding.version).ok_or(Error::Invariant)?;
                if let Some(v)=fact.constant(binding.slice.mask){
                    let shift=binding.slice.mask.trailing_zeros();
                    let bits=binding.slice.mask.count_ones();
                    if bits!=u32::from(width.bits())||bits>64{return Err(Error::Invariant)}
                    let n=usize::from(width.bits()).div_ceil(8);
                    op=Op::Constant{width:*width,little_endian:(v>>shift).to_le_bytes()[..n].to_vec()};
                    proof=Some((binding.version,binding.slice.mask,v));
                }
            }
            let id=candidate.append(op,node.source).map_err(Error::Ir)?;
            if id.index() as usize!=index{return Err(Error::Invariant)}
            if let Some((definition,mask,value))=proof{substitutions.push(Substitution{original:id,definition,mask,value});}
        }
        let rebuilt=simp::simplify(&candidate,32,simp::MAX_WORK).map_err(Error::Simplify)?;
        total=total.checked_add(rebuilt.arena.nodes().len()).ok_or(Error::Budget)?;
        if total>MAX_RECONSTRUCTED{return Err(Error::Budget)}
        if rebuilt.mapping.len()!=source.nodes().len(){return Err(Error::Invariant)}
        let mapping=rebuilt.mapping.iter().enumerate().map(|(index,m)|{
            if m.source!=Some(statement.address){return Err(Error::Invariant)}
            let target=rebuilt.arena.get(m.value).map_err(Error::Ir)?;
            if target.ty!=source.nodes()[index].ty{return Err(Error::Invariant)}
            Ok(Mapping{original:index,rebuilt:m.value,source:statement.address,rule:m.rule})
        }).collect::<Result<Vec<_>,_>>()?;
        let expressions=rebuilt.arena.nodes().iter().map(|n|d::expression(n,bindings,statement.address).map_err(Error::Foundation)).collect::<Result<Vec<_>,_>>()?;
        let root=match &statement.kind{
            d::StatementKind::Assign{value,..}=>Some(mapping.get(value.index() as usize).ok_or(Error::Invariant)?.rebuilt),
            _=>None,
        };
        statements.push(Statement{row,address:statement.address,root,expressions,mapping,substitutions});
    }
    Ok(Program{original,statements})
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::decompiler::ExpressionKind as E;
    fn root(s:&Statement)->&E{&s.expressions[s.root.unwrap().index() as usize].kind}
    #[test]fn proven_constant_copy_is_folded(){
        let p=reconstruct(Architecture::X64,0x1000,&[0xb8,42,0,0,0,0x48,0x89,0xc1]).unwrap();
        assert_eq!(root(&p.statements[1]),&E::Literal(42u64.to_le_bytes().to_vec()));
        let proof=p.statements[1].substitutions[0];
        assert_eq!(Some(proof.definition),p.original.evidence.rows[0].output);
        assert_eq!(proof.mask,u64::MAX);assert_eq!(proof.value,42);
    }
    #[test]fn unknown_partial_read_is_preserved(){
        let p=reconstruct(Architecture::X64,0,&[0xb0,42,0x48,0x89,0xc1]).unwrap();
        assert!(matches!(root(&p.statements[1]),E::Read(_)));
        assert!(p.statements[1].substitutions.is_empty());
    }
    #[test]fn high_byte_extraction_uses_slice_offset(){
        let p=reconstruct(Architecture::X64,0,&[0xb4,42,0x88,0xe3]).unwrap();
        assert_eq!(root(&p.statements[1]),&E::Literal(vec![42]));
        assert_eq!(p.statements[1].substitutions[0].mask,0xff00);
    }
    #[test]fn arm_proven_arithmetic_folds(){
        let p=reconstruct(Architecture::A32,0,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]).unwrap();
        assert_eq!(root(&p.statements[1]),&E::Literal(30u32.to_le_bytes().to_vec()));
        assert!(p.statements[1].mapping.iter().all(|m|m.source==4));
    }
    #[test]fn opaque_barrier_never_invents_constant(){
        let p=reconstruct(Architecture::X64,0,&[0xb8,1,0,0,0,0x01,0xd8,0x48,0x89,0xc1]).unwrap();
        assert!(p.statements[1].root.is_none());
        assert!(matches!(root(&p.statements[2]),E::Read(_)));
    }
    #[test]fn divergent_phi_is_not_substituted(){
        let p=reconstruct(Architecture::X64,0,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1]).unwrap();
        assert!(matches!(root(p.statements.last().unwrap()),E::Read(_)));
        assert!(p.statements.last().unwrap().substitutions.is_empty());
    }
    #[test]fn truncated_prefix_retains_no_effect(){
        let p=reconstruct(Architecture::X64,0,&[0x90,0xb8,1]).unwrap();
        assert_eq!(p.original.consumed,1);assert!(p.statements[0].root.is_none());
    }
    #[test]fn budget_is_atomic(){
        assert!(matches!(reconstruct(Architecture::X64,0,&vec![0x90;d::MAX_WINDOW+1]),Err(Error::Foundation(d::Error::Budget))));
    }
}
