//! Bounded undo/redo of validated semantic label changes. No byte mutation.
//! Revisions are monotonic, including undo and redo. Failed actions leave
//! both stacks and the session unchanged. New edits discard the redo branch.
use crate::{refactor_rename::{self as rename,Session,Rename,Change},refactor_validation::{self as validation,Preview},instruction_route::Architecture};
use std::collections::VecDeque;
pub const MAX_HISTORY:usize=128;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Open(rename::Error),Validation(validation::Error),Revision,EmptyUndo,EmptyRedo,Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Status{pub revision:u64,pub undo:usize,pub redo:usize,pub evicted:u64}
#[derive(Debug)]
pub struct History{session:Session,undo:VecDeque<Vec<Change>>,redo:Vec<Vec<Change>>,evicted:u64}
impl History{
    pub fn open(arch:Architecture,pc:u64,bytes:&[u8])->Result<Self,Error>{
        Ok(Self{session:Session::open(arch,pc,bytes).map_err(Error::Open)?,undo:VecDeque::new(),redo:Vec::new(),evicted:0})
    }
    pub fn session(&self)->&Session{&self.session}
    pub fn status(&self)->Status{Status{revision:self.session.revision(),undo:self.undo.len(),redo:self.redo.len(),evicted:self.evicted}}
    fn check(&self,revision:u64)->Result<(),Error>{
        if revision!=self.session.revision(){return Err(Error::Revision)} Ok(())
    }
    pub fn apply(&mut self,revision:u64,edits:&[Rename],limit:usize)->Result<Preview,Error>{
        self.check(revision)?;
        let p=validation::apply(&mut self.session,revision,edits,limit).map_err(Error::Validation)?;
        if !p.receipt.changes.is_empty(){
            self.redo.clear();
            if self.undo.len()==MAX_HISTORY{self.undo.pop_front();self.evicted=self.evicted.saturating_add(1);}
            self.undo.push_back(p.receipt.changes.clone());
        }
        Ok(p)
    }
    fn replay(&mut self,revision:u64,changes:&[Change],reverse:bool,limit:usize)->Result<Preview,Error>{
        let mut edits=Vec::with_capacity(changes.len());
        for c in changes{
            let symbol=self.session.catalog().lookup(c.symbol).ok_or(Error::Invariant)?;
            let target=self.session.catalog().handle(c.symbol).map_err(|_|Error::Invariant)?;
            let (current,next)=if reverse{(&c.after,&c.before)}else{(&c.before,&c.after)};
            if self.session.label(&target).map_err(|_|Error::Invariant)?!=current{return Err(Error::Invariant)}
            edits.push(Rename{target,name:if next==&symbol.name{None}else{Some(next.clone())}});
        }
        validation::apply(&mut self.session,revision,&edits,limit).map_err(Error::Validation)
    }
    pub fn undo(&mut self,revision:u64,limit:usize)->Result<Preview,Error>{
        self.check(revision)?;
        let changes=self.undo.back().ok_or(Error::EmptyUndo)?.clone();
        let p=self.replay(revision,&changes,true,limit)?;
        self.undo.pop_back();self.redo.push(changes);Ok(p)
    }
    pub fn redo(&mut self,revision:u64,limit:usize)->Result<Preview,Error>{
        self.check(revision)?;
        let changes=self.redo.last().ok_or(Error::EmptyRedo)?.clone();
        let p=self.replay(revision,&changes,false,limit)?;
        self.redo.pop();self.undo.push_back(changes);Ok(p)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::{refactor_symbols::{Handle,LocalSymbol},decompiler_pseudocode::MAX_TEXT_BYTES,refactor_references};
    const CODE:&[u8]=&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x48,0x89,0xc1];
    fn h()->History{History::open(Architecture::X64,0,CODE).unwrap()}
    fn target(h:&History,row:usize)->Handle{
        let id=h.session().catalog().program().control.expressions.original.evidence.rows[row].output.unwrap();
        h.session().catalog().handle(LocalSymbol::Variable(id)).unwrap()
    }
    fn edit(target:Handle,name:&str)->Rename{Rename{target,name:Some(name.into())}}
    #[test]fn roundtrip_restores_exact_text_and_monotonic_revision(){
        let mut h=h();let a=target(&h,0);
        let original=refactor_references::render(h.session(),MAX_TEXT_BYTES).unwrap().lines;
        let changed=h.apply(0,&[edit(a,"valor")],MAX_TEXT_BYTES).unwrap();
        assert_eq!(h.undo(1,MAX_TEXT_BYTES).unwrap().lines,original);
        assert_eq!(h.redo(2,MAX_TEXT_BYTES).unwrap().lines,changed.lines);
        assert_eq!(h.status(),Status{revision:3,undo:1,redo:0,evicted:0});
        assert_eq!(h.session().catalog().window().bytes(),CODE);
    }
    #[test]fn batch_swap_undo_and_redo_are_atomic(){
        let mut h=h();let a=target(&h,0);let b=target(&h,1);
        let x=h.session().label(&a).unwrap().to_owned();let y=h.session().label(&b).unwrap().to_owned();
        h.apply(0,&[edit(a.clone(),&y),edit(b.clone(),&x)],MAX_TEXT_BYTES).unwrap();
        h.undo(1,MAX_TEXT_BYTES).unwrap();assert_eq!(h.session().label(&a).unwrap(),x);
        assert_eq!(h.session().label(&b).unwrap(),y);
        h.redo(2,MAX_TEXT_BYTES).unwrap();assert_eq!(h.session().label(&a).unwrap(),y);
    }
    #[test]fn new_edit_discards_redo_but_noop_does_not(){
        let mut h=h();let a=target(&h,0);
        h.apply(0,&[edit(a.clone(),"first")],MAX_TEXT_BYTES).unwrap();h.undo(1,MAX_TEXT_BYTES).unwrap();
        h.apply(2,&[],MAX_TEXT_BYTES).unwrap();assert_eq!(h.status().redo,1);
        h.apply(2,&[edit(a,"second")],MAX_TEXT_BYTES).unwrap();assert_eq!(h.status().redo,0);
        assert_eq!(h.redo(3,MAX_TEXT_BYTES),Err(Error::EmptyRedo));
    }
    #[test]fn failed_replay_preserves_both_stacks(){
        let mut h=h();let a=target(&h,0);
        h.apply(0,&[edit(a.clone(),"first")],MAX_TEXT_BYTES).unwrap();let before=h.status();
        assert!(matches!(h.undo(1,1),Err(Error::Validation(_))));
        assert_eq!(h.status(),before);assert_eq!(h.session().label(&a).unwrap(),"first");
        h.undo(1,MAX_TEXT_BYTES).unwrap();let before=h.status();
        assert!(matches!(h.redo(2,1),Err(Error::Validation(_))));assert_eq!(h.status(),before);
    }
    #[test]fn failed_new_edit_does_not_clear_redo(){
        let mut h=h();let a=target(&h,0);
        h.apply(0,&[edit(a.clone(),"first")],MAX_TEXT_BYTES).unwrap();h.undo(1,MAX_TEXT_BYTES).unwrap();
        let before=h.status();assert!(matches!(h.apply(2,&[edit(a,"if")],MAX_TEXT_BYTES),Err(Error::Validation(_))));
        assert_eq!(h.status(),before);
    }
    #[test]fn stale_revision_and_empty_history_rejected(){
        let mut h=h();assert_eq!(h.undo(0,MAX_TEXT_BYTES),Err(Error::EmptyUndo));
        assert_eq!(h.redo(0,MAX_TEXT_BYTES),Err(Error::EmptyRedo));
        assert_eq!(h.undo(9,MAX_TEXT_BYTES),Err(Error::Revision));
    }
    #[test]fn bounded_history_evicts_oldest_only(){
        let mut h=h();let a=target(&h,0);
        for i in 0..=MAX_HISTORY{h.apply(i as u64,&[edit(a.clone(),&format!("value_{i}"))],MAX_TEXT_BYTES).unwrap();}
        assert_eq!(h.status().undo,MAX_HISTORY);assert_eq!(h.status().evicted,1);
        for _ in 0..MAX_HISTORY{h.undo(h.status().revision,MAX_TEXT_BYTES).unwrap();}
        assert_eq!(h.session().label(&a).unwrap(),"value_0");
        assert_eq!(h.status().redo,MAX_HISTORY);assert_eq!(h.status().undo,0);
    }
}
