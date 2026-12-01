//! Semantic reference and dependency projection for the rename overlay.
//! References come from typed SSA and CFG, never text matching.
use crate::{refactor_rename::{self as rename,Session},refactor_symbols::{Handle,LocalSymbol},decompiler_variables::{Origin,Use},decompiler_pseudocode as pseudo,control_flow_graph::{Destination,Kind}};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Rename(rename::Error),Render(pseudo::Error),Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Reference{
    Declaration,
    Read{row:usize,slot:usize},
    Preserve{row:usize},
    Phi{definition:LocalSymbol,predecessor:usize},
    BlockEntry{definition:LocalSymbol},
    IncomingEdge{from:usize,kind:Kind},
}
pub fn references(session:&Session,target:&Handle)->Result<Vec<Reference>,Error>{
    let c=session.catalog();
    let s=c.resolve(target).map_err(|e|Error::Rename(rename::Error::Symbols(e)))?;
    let p=c.program();let mut out=vec![Reference::Declaration];
    match s.local{
        LocalSymbol::Variable(id)=>{
            let v=p.variables.get(id.index()).ok_or(Error::Invariant)?;
            for u in &v.uses{out.push(match *u{
                Use::Read{row,slot}=>Reference::Read{row,slot},
                Use::Preserve{row}=>Reference::Preserve{row},
                Use::Phi{definition,predecessor}=>Reference::Phi{definition:LocalSymbol::Variable(definition),predecessor},
            });}
        },
        LocalSymbol::Block(id)=>{
            for v in &p.variables{
                if matches!(&v.origin,Origin::Entry{block,..} if *block==id){
                    out.push(Reference::BlockEntry{definition:LocalSymbol::Variable(v.id)});
                }
            }
            for b in &p.control.blocks{
                for e in &b.outgoing{
                    if e.destination==Destination::Block(id){out.push(Reference::IncomingEdge{from:b.id,kind:e.kind});}
                }
            }
        },
    }
    Ok(out)
}
/// Regenerate from the immutable snapshot, applying validated aliases only
/// at semantic sites. Proven constant substitutions may remove textual reads;
/// the original SSA reference list remains available independently.
pub fn render(session:&Session,limit:usize)->Result<pseudo::Output,Error>{
    let w=session.catalog().window();
    pseudo::generate_labeled(w.architecture(),w.address(),w.bytes(),session.aliases(),limit).map_err(Error::Render)
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::{instruction_route::Architecture,refactor_rename::Rename};
    const DIAMOND:&[u8]=&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1];
    fn edit(target:Handle,name:&str)->Rename{Rename{target,name:Some(name.into())}}
    #[test]fn empty_overlay_matches_original(){
        let s=Session::open(Architecture::X64,0,DIAMOND).unwrap();
        assert_eq!(render(&s,pseudo::MAX_TEXT_BYTES).unwrap().lines,pseudo::generate(Architecture::X64,0,DIAMOND,pseudo::MAX_TEXT_BYTES).unwrap().lines);
    }
    #[test]fn phi_and_read_propagate_by_identity(){
        let mut s=Session::open(Architecture::X64,0,DIAMOND).unwrap();
        let p=s.catalog().program();
        let id=p.control.expressions.original.evidence.rows.last().unwrap().inputs[0].version;
        let h=s.catalog().handle(LocalSymbol::Variable(id)).unwrap();
        assert!(references(&s,&h).unwrap().iter().any(|r|matches!(r,Reference::Read{..})));
        s.rename(0,&[edit(h,"merged_value")]).unwrap();
        let t=render(&s,pseudo::MAX_TEXT_BYTES).unwrap().text();
        assert!(t.contains("declare bits64 merged_value"));
        assert!(t.contains("slice(merged_value,"));
    }
    #[test]fn incoming_phi_value_is_renamed(){
        let mut s=Session::open(Architecture::X64,0,DIAMOND).unwrap();
        let id=s.catalog().program().control.expressions.original.evidence.rows[1].output.unwrap();
        let h=s.catalog().handle(LocalSymbol::Variable(id)).unwrap();
        assert!(references(&s,&h).unwrap().iter().any(|r|matches!(r,Reference::Phi{..})));
        s.rename(0,&[edit(h,"branch_value")]).unwrap();
        let t=render(&s,pseudo::MAX_TEXT_BYTES).unwrap().text();
        assert!(t.contains("B1:branch_value"));assert!(t.contains("branch_value = write_slice"));
    }
    #[test]fn block_alias_updates_labels_edges_and_regions(){
        let mut s=Session::open(Architecture::X64,0,DIAMOND).unwrap();
        let h=s.catalog().handle(LocalSymbol::Block(3)).unwrap();
        assert!(references(&s,&h).unwrap().contains(&Reference::IncomingEdge{from:1,kind:Kind::Jump}));
        s.rename(0,&[edit(h,"join_point")]).unwrap();
        let t=render(&s,pseudo::MAX_TEXT_BYTES).unwrap().text();
        assert!(t.contains("join join_point"));assert!(t.contains("-> join_point;"));
        assert!(t.contains("join_point: //"));assert!(t.contains("entry join_point"));assert!(!t.contains("B3"));
    }
    #[test]fn preserved_write_updates_old_definition(){
        let mut s=Session::open(Architecture::X64,0,&[0xb8,1,0,0,0,0xb4,2]).unwrap();
        let id=s.catalog().program().control.expressions.original.evidence.rows[0].output.unwrap();
        let h=s.catalog().handle(LocalSymbol::Variable(id)).unwrap();
        assert!(references(&s,&h).unwrap().contains(&Reference::Preserve{row:1}));
        s.rename(0,&[edit(h,"old_value")]).unwrap();
        assert!(render(&s,pseudo::MAX_TEXT_BYTES).unwrap().text().contains("write_slice(old_value,"));
    }
    #[test]fn stale_reference_and_output_budget_fail_closed(){
        let s=Session::open(Architecture::X64,0,DIAMOND).unwrap();
        let foreign=Session::open(Architecture::X64,0x1000,DIAMOND).unwrap();
        let h=foreign.catalog().handle(LocalSymbol::Block(0)).unwrap();
        assert!(matches!(references(&s,&h),Err(Error::Rename(_))));
        assert!(matches!(render(&s,1),Err(Error::Render(pseudo::Error::Budget))));
    }
}
