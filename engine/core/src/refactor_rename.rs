//! Semantic display-name overlay for exact-window symbol identities.
//! Renaming changes metadata only, not binary bytes or original source.
//! A batch is atomic, permits name swaps, and rejects stale handles.
use crate::{refactor_symbols::{self as symbols,Catalog,Handle,LocalSymbol},instruction_route::Architecture};
use std::collections::{BTreeMap,BTreeSet};
pub const MAX_NAME_BYTES:usize=64;
pub const MAX_BATCH:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Symbols(symbols::Error),InvalidName,ReservedName,Collision,DuplicateTarget,Budget,Revision}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Rename{pub target:Handle,pub name:Option<String>}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Change{pub symbol:LocalSymbol,pub before:String,pub after:String}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Receipt{pub revision:u64,pub changes:Vec<Change>}
#[derive(Debug)]
pub struct Session{catalog:Catalog,aliases:BTreeMap<LocalSymbol,String>,revision:u64}
fn validate(s:&str)->Result<(),Error>{
    if s.is_empty()||s.len()>MAX_NAME_BYTES{return Err(Error::InvalidName)}
    let mut b=s.bytes();
    let first=b.next().ok_or(Error::InvalidName)?;
    if !(first.is_ascii_alphabetic()||first==b'_')||!b.all(|x|x.is_ascii_alphanumeric()||x==b'_'){return Err(Error::InvalidName)}
    // Reserve the pseudo-IR vocabulary and generated temporary/type families.
    if matches!(s,"if"|"else"|"while"|"for"|"do"|"switch"|"case"|"break"|"continue"|"return"|"goto"|"true"|"false"|"bool"|"none"|"declare"|"edge"|"always"|"slice"|"write_slice"|"unknown"|"opaque_instruction"|"no_gpr_effect"|"add_mod"|"sub_mod"|"mul_mod"|"neg_mod"|"and"|"or"|"xor"|"not"|"eq"|"ult"|"shl"|"lshr"|"ashr"|"rol"|"ror"|"extract"|"zext"|"sext"|"select"|"concat"|"condition_code"|"register_test_unknown"|"thumb_context_unverified"|"next"|"jump"|"call"|"possible_return"|"predicate_false"|"trap"|"unknown_transfer"|"interior"|"undecoded"|"external"|"indirect_unknown"|"address_overflow"|"return_unknown_value"|"unknown_target"|"end_of_window"|"external_unknown")
        ||s.strip_prefix("bits").is_some_and(|r|!r.is_empty()&&r.bytes().all(|x|x.is_ascii_digit()))
        ||s.strip_prefix('e').and_then(|r|r.split_once('_')).is_some_and(|(a,b)|!a.is_empty()&&!b.is_empty()&&a.bytes().chain(b.bytes()).all(|x|x.is_ascii_digit())){
        return Err(Error::ReservedName)
    }
    Ok(())
}
impl Session{
    pub fn open(arch:Architecture,pc:u64,bytes:&[u8])->Result<Self,Error>{
        Ok(Self{catalog:Catalog::open(arch,pc,bytes).map_err(Error::Symbols)?,aliases:BTreeMap::new(),revision:0})
    }
    pub fn catalog(&self)->&Catalog{&self.catalog}
    pub fn revision(&self)->u64{self.revision}
    pub fn aliases(&self)->&BTreeMap<LocalSymbol,String>{&self.aliases}
    pub fn label(&self,target:&Handle)->Result<&str,Error>{
        let s=self.catalog.resolve(target).map_err(Error::Symbols)?;
        Ok(self.aliases.get(&s.local).map(String::as_str).unwrap_or(&s.name))
    }
    pub(crate) fn prepare(&self,expected_revision:u64,edits:&[Rename])->Result<(BTreeMap<LocalSymbol,String>,Receipt),Error>{
        if expected_revision!=self.revision{return Err(Error::Revision)}
        if edits.len()>MAX_BATCH{return Err(Error::Budget)}
        let mut proposed=self.aliases.clone();
        let mut seen=BTreeSet::new();let mut changes=Vec::new();
        for e in edits{
            let s=self.catalog.resolve(&e.target).map_err(Error::Symbols)?;
            if !seen.insert(s.local){return Err(Error::DuplicateTarget)}
            let before=self.aliases.get(&s.local).map(String::as_str).unwrap_or(&s.name);
            let after=match &e.name{Some(n)=>{validate(n)?;n.as_str()},None=>s.name.as_str()};
            if before!=after{changes.push(Change{symbol:s.local,before:before.to_owned(),after:after.to_owned()});}
            if after==s.name{proposed.remove(&s.local);}else{proposed.insert(s.local,after.to_owned());}
        }
        let mut names=BTreeSet::new();
        for s in self.catalog.symbols(){
            let n=proposed.get(&s.local).map(String::as_str).unwrap_or(&s.name);
            if !names.insert(n){return Err(Error::Collision)}
        }
        let revision=if changes.is_empty(){self.revision}else{self.revision.checked_add(1).ok_or(Error::Revision)?};
        Ok((proposed,Receipt{revision,changes}))
    }
    pub fn rename(&mut self,expected_revision:u64,edits:&[Rename])->Result<Receipt,Error>{
        let (proposed,receipt)=self.prepare(expected_revision,edits)?;
        self.aliases=proposed;self.revision=receipt.revision;
        Ok(receipt)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const CODE:&[u8]=&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x48,0x89,0xc1];
    fn session()->Session{Session::open(Architecture::X64,0,CODE).unwrap()}
    fn handle(s:&Session,row:usize)->Handle{
        let id=s.catalog().program().control.expressions.original.evidence.rows[row].output.unwrap();
        s.catalog().handle(LocalSymbol::Variable(id)).unwrap()
    }
    fn edit(target:Handle,name:&str)->Rename{Rename{target,name:Some(name.into())}}
    #[test]fn rename_only_exact_symbol(){
        let mut s=session();let a=handle(&s,0);let b=handle(&s,1);
        let old_b=s.label(&b).unwrap().to_owned();
        let r=s.rename(0,&[edit(a.clone(),"valor_total")]).unwrap();
        assert_eq!(r.revision,1);assert_eq!(r.changes.len(),1);
        assert_eq!(s.label(&a).unwrap(),"valor_total");assert_eq!(s.label(&b).unwrap(),old_b);
        assert_eq!(s.catalog().window().bytes(),CODE);
    }
    #[test]fn collision_is_atomic(){
        let mut s=session();let a=handle(&s,0);let b=handle(&s,1);
        let name=s.label(&b).unwrap().to_owned();
        assert_eq!(s.rename(0,&[edit(a,&name)]),Err(Error::Collision));
        assert!(s.aliases().is_empty());assert_eq!(s.revision(),0);
    }
    #[test]fn batch_swap_is_atomic_and_allowed(){
        let mut s=session();let a=handle(&s,0);let b=handle(&s,1);
        let x=s.label(&a).unwrap().to_owned();let y=s.label(&b).unwrap().to_owned();
        s.rename(0,&[edit(a.clone(),&y),edit(b.clone(),&x)]).unwrap();
        assert_eq!(s.label(&a).unwrap(),y);assert_eq!(s.label(&b).unwrap(),x);
    }
    #[test]fn reset_and_noop_revision(){
        let mut s=session();let a=handle(&s,0);let old=s.label(&a).unwrap().to_owned();
        s.rename(0,&[edit(a.clone(),"valor")]).unwrap();
        assert_eq!(s.rename(1,&[edit(a.clone(),"valor")]).unwrap().revision,1);
        s.rename(1,&[Rename{target:a.clone(),name:None}]).unwrap();
        assert_eq!(s.label(&a).unwrap(),old);assert!(s.aliases().is_empty());assert_eq!(s.revision(),2);
    }
    #[test]fn invalid_or_reserved_names_rejected(){
        let mut s=session();let a=handle(&s,0);
        for n in ["","9abc","a b","x;evil","é","if","bits64","e1_2","write_slice"]{
            assert!(matches!(s.rename(0,&[edit(a.clone(),n)]),Err(Error::InvalidName|Error::ReservedName)));
        }
        assert_eq!(s.rename(0,&[edit(a,&"a".repeat(65))]),Err(Error::InvalidName));
        assert!(s.aliases().is_empty());
    }
    #[test]fn stale_handles_and_revisions_rejected(){
        let mut s=session();let a=handle(&s,0);
        let foreign=Session::open(Architecture::X64,0x1000,CODE).unwrap();let b=handle(&foreign,0);
        assert_eq!(s.rename(0,&[edit(b,"other")]),Err(Error::Symbols(symbols::Error::Stale)));
        s.rename(0,&[edit(a.clone(),"value")]).unwrap();
        assert_eq!(s.rename(0,&[edit(a,"old_revision")]),Err(Error::Revision));
    }
    #[test]fn duplicate_target_rolls_back(){
        let mut s=session();let a=handle(&s,0);
        assert_eq!(s.rename(0,&[edit(a.clone(),"one"),edit(a,"two")]),Err(Error::DuplicateTarget));
        assert!(s.aliases().is_empty());
    }
    #[test]fn block_rename_and_cross_namespace_collision(){
        let mut s=session();let a=handle(&s,0);let b=s.catalog().handle(LocalSymbol::Block(0)).unwrap();
        s.rename(0,&[edit(b.clone(),"entry_block")]).unwrap();
        assert_eq!(s.label(&b).unwrap(),"entry_block");
        assert_eq!(s.rename(1,&[edit(a,"entry_block")]),Err(Error::Collision));
    }
}
