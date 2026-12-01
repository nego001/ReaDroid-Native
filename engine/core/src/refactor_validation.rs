//! Preflight and atomic application of metadata-only renames.
//! Validate exact snapshot, semantic projection and rendering budget.
//! No claim of equivalence for edits to executable instructions.
use crate::{refactor_rename::{self as rename,Session,Rename,Receipt},decompiler_pseudocode as pseudo,decompiler_variables as vars};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Rename(rename::Error),Render(pseudo::Error),Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Preview{pub base_revision:u64,pub receipt:Receipt,pub before_bytes:usize,pub after_bytes:usize,pub lines:Vec<pseudo::Line>}
fn equivalent(a:&vars::Program,b:&vars::Program)->bool{
    let x=&a.control;let y=&b.control;
    let xo=&x.expressions.original;let yo=&y.expressions.original;
    a.variables==b.variables&&x.blocks==y.blocks&&x.regions==y.regions&&
    x.expressions.statements==y.expressions.statements&&
    xo.architecture==yo.architecture&&xo.start==yo.start&&xo.requested==yo.requested&&xo.consumed==yo.consumed&&
    xo.stop==yo.stop&&xo.open_entries==yo.open_entries&&xo.blocks==yo.blocks&&xo.statements==yo.statements&&
    xo.evidence.graph==yo.evidence.graph&&xo.evidence.definitions==yo.evidence.definitions&&
    xo.evidence.rows==yo.evidence.rows&&xo.evidence.blocks==yo.evidence.blocks
}
pub fn preview(session:&Session,expected_revision:u64,edits:&[Rename],limit:usize)->Result<Preview,Error>{
    let (aliases,receipt)=session.prepare(expected_revision,edits).map_err(Error::Rename)?;
    let w=session.catalog().window();
    let before=pseudo::generate_labeled(w.architecture(),w.address(),w.bytes(),session.aliases(),limit).map_err(Error::Render)?;
    let after=pseudo::generate_labeled(w.architecture(),w.address(),w.bytes(),&aliases,limit).map_err(Error::Render)?;
    if !equivalent(session.catalog().program(),&before.program.variables)||
       !equivalent(&before.program.variables,&after.program.variables)||
       before.program.variable_types!=after.program.variable_types||
       before.program.statements!=after.program.statements||
       before.lines.len()!=after.lines.len()||
       before.lines.iter().zip(&after.lines).any(|(a,b)|a.scope!=b.scope){
        return Err(Error::Invariant)
    }
    if receipt.changes.is_empty()&&before.lines!=after.lines{return Err(Error::Invariant)}
    Ok(Preview{base_revision:expected_revision,receipt,before_bytes:before.text_bytes,after_bytes:after.text_bytes,lines:after.lines})
}
/// Revalidate under exclusive access; no previously displayed preview is trusted.
pub fn apply(session:&mut Session,expected_revision:u64,edits:&[Rename],limit:usize)->Result<Preview,Error>{
    let checked=preview(session,expected_revision,edits,limit)?;
    // No other mutation can interleave between preview and rename.
    session.rename(expected_revision,edits).map_err(Error::Rename)?;
    Ok(checked)
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::{instruction_route::Architecture,refactor_symbols::{Handle,LocalSymbol}};
    const CODE:&[u8]=&[0xb8,1,0,0,0,0xb4,2,0x48,0x89,0xc1];
    fn session()->Session{Session::open(Architecture::X64,0,CODE).unwrap()}
    fn handle(s:&Session)->Handle{
        let id=s.catalog().program().control.expressions.original.evidence.rows[0].output.unwrap();
        s.catalog().handle(LocalSymbol::Variable(id)).unwrap()
    }
    fn edit(s:&Session,name:&str)->Rename{Rename{target:handle(s),name:Some(name.into())}}
    #[test]fn preview_does_not_change_session(){
        let s=session();let e=edit(&s,"original_value");
        let p=preview(&s,0,&[e],pseudo::MAX_TEXT_BYTES).unwrap();
        assert_eq!(p.receipt.revision,1);assert_eq!(s.revision(),0);assert!(s.aliases().is_empty());
        assert!(p.lines.iter().any(|l|l.text.contains("original_value")));
    }
    #[test]fn validated_commit_matches_preview(){
        let mut s=session();let e=edit(&s,"value");
        let p=preview(&s,0,&[e.clone()],pseudo::MAX_TEXT_BYTES).unwrap();
        assert_eq!(apply(&mut s,0,&[e],pseudo::MAX_TEXT_BYTES).unwrap(),p);
        assert_eq!(s.revision(),1);assert_eq!(s.catalog().window().bytes(),CODE);
        assert_eq!(crate::refactor_references::render(&s,pseudo::MAX_TEXT_BYTES).unwrap().lines,p.lines);
    }
    #[test]fn output_budget_rolls_back_even_valid_alias(){
        let mut s=session();let e=edit(&s,&"a".repeat(64));
        let p=preview(&s,0,&[e.clone()],pseudo::MAX_TEXT_BYTES).unwrap();
        assert!(p.after_bytes>p.before_bytes);
        assert_eq!(apply(&mut s,0,&[e],p.after_bytes-1),Err(Error::Render(pseudo::Error::Budget)));
        assert_eq!(s.revision(),0);assert!(s.aliases().is_empty());
    }
    #[test]fn stale_preview_cannot_be_applied(){
        let mut s=session();let e=edit(&s,"one");let other=edit(&s,"two");
        preview(&s,0,&[e.clone()],pseudo::MAX_TEXT_BYTES).unwrap();
        apply(&mut s,0,&[other],pseudo::MAX_TEXT_BYTES).unwrap();
        assert_eq!(apply(&mut s,0,&[e],pseudo::MAX_TEXT_BYTES),Err(Error::Rename(rename::Error::Revision)));
        assert_eq!(s.label(&handle(&s)).unwrap(),"two");
    }
    #[test]fn collision_fails_before_commit(){
        let mut s=session();let b=s.catalog().handle(LocalSymbol::Block(0)).unwrap();
        let e=edit(&s,s.label(&b).unwrap());
        assert_eq!(apply(&mut s,0,&[e],pseudo::MAX_TEXT_BYTES),Err(Error::Rename(rename::Error::Collision)));
        assert!(s.aliases().is_empty());
    }
    #[test]fn noop_keeps_revision_and_text(){
        let mut s=session();let p=apply(&mut s,0,&[],pseudo::MAX_TEXT_BYTES).unwrap();
        assert_eq!(p.before_bytes,p.after_bytes);assert_eq!(p.receipt.revision,0);
        assert!(p.receipt.changes.is_empty());
    }
}
