//! Exact-window semantic symbol identity. Names are labels, not identities.
//! A handle is valid only against the same architecture, address and bytes.
//! No filesystem mutation, binary patching or original source recovery.
use crate::{decompiler_variables as vars,instruction_route::Architecture,ir_ssa::Id,register_alias::Storage};
use std::sync::Arc;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Variables(vars::Error),Stale,Missing,Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct WindowIdentity{arch:Architecture,pc:u64,bytes:Arc<[u8]>}
impl WindowIdentity{
    pub fn architecture(&self)->Architecture{self.arch}
    pub fn address(&self)->u64{self.pc}
    pub fn bytes(&self)->&[u8]{&self.bytes}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum LocalSymbol{Variable(Id),Block(usize)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Handle{window:WindowIdentity,local:LocalSymbol}
impl Handle{
    pub fn local(&self)->LocalSymbol{self.local}
    pub fn window(&self)->&WindowIdentity{&self.window}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Origin{Entry{block:usize},Assignment{row:usize},Opaque{row:usize},Block{block:usize}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Symbol{pub local:LocalSymbol,pub name:String,pub address:u64,pub storage:Option<Storage>,pub origin:Origin}
#[derive(Debug)]
pub struct Catalog{
    window:WindowIdentity,
    program:vars::Program,
    symbols:Vec<Symbol>,
    variable_count:usize,
}
impl Catalog{
    pub fn open(arch:Architecture,pc:u64,bytes:&[u8])->Result<Self,Error>{
        let program=vars::recover(arch,pc,bytes).map_err(Error::Variables)?;
        let c=&program.control;
        let rows=&c.expressions.original.statements;
        let mut symbols=Vec::with_capacity(program.variables.len()+c.blocks.len());
        for (i,v) in program.variables.iter().enumerate(){
            if v.id.index()!=i{return Err(Error::Invariant)}
            let (address,origin)=match &v.origin{
                vars::Origin::Entry{block,..}=>(c.blocks.get(*block).ok_or(Error::Invariant)?.address,Origin::Entry{block:*block}),
                vars::Origin::Assignment{row,..}=>(rows.get(*row).ok_or(Error::Invariant)?.address,Origin::Assignment{row:*row}),
                vars::Origin::Opaque{row}=>(rows.get(*row).ok_or(Error::Invariant)?.address,Origin::Opaque{row:*row}),
            };
            symbols.push(Symbol{local:LocalSymbol::Variable(v.id),name:v.name.clone(),address,storage:Some(v.storage),origin});
        }
        let variable_count=symbols.len();
        for (i,b) in c.blocks.iter().enumerate(){
            if b.id!=i{return Err(Error::Invariant)}
            symbols.push(Symbol{local:LocalSymbol::Block(i),name:format!("B{i}"),address:b.address,storage:None,origin:Origin::Block{block:i}});
        }
        Ok(Self{window:WindowIdentity{arch,pc,bytes:Arc::from(bytes)},program,symbols,variable_count})
    }
    pub fn window(&self)->&WindowIdentity{&self.window}
    pub fn program(&self)->&vars::Program{&self.program}
    pub fn symbols(&self)->&[Symbol]{&self.symbols}
    pub fn lookup(&self,local:LocalSymbol)->Option<&Symbol>{
        let i=match local{LocalSymbol::Variable(id)=>id.index(),LocalSymbol::Block(i)=>self.variable_count.checked_add(i)?};
        self.symbols.get(i).filter(|s|s.local==local)
    }
    pub fn handle(&self,local:LocalSymbol)->Result<Handle,Error>{
        self.lookup(local).ok_or(Error::Missing)?;
        Ok(Handle{window:self.window.clone(),local})
    }
    pub fn resolve(&self,h:&Handle)->Result<&Symbol,Error>{
        if h.window!=self.window{return Err(Error::Stale)}
        self.lookup(h.local).ok_or(Error::Missing)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const CODE:&[u8]=&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x48,0x89,0xc1];
    #[test]fn repeated_analysis_same_exact_identity(){
        let a=Catalog::open(Architecture::X64,0x1000,CODE).unwrap();
        let b=Catalog::open(Architecture::X64,0x1000,CODE).unwrap();
        for s in a.symbols(){let h=a.handle(s.local).unwrap();assert_eq!(b.resolve(&h).unwrap(),s);}
    }
    #[test]fn same_register_distinct_definitions(){
        let c=Catalog::open(Architecture::X64,0,CODE).unwrap();
        let rows=&c.program().control.expressions.original.evidence.rows;
        let a=c.handle(LocalSymbol::Variable(rows[0].output.unwrap())).unwrap();
        let b=c.handle(LocalSymbol::Variable(rows[1].output.unwrap())).unwrap();
        assert_ne!(a,b);
        assert_eq!(c.resolve(&a).unwrap().storage,c.resolve(&b).unwrap().storage);
        assert_ne!(c.resolve(&a).unwrap().address,c.resolve(&b).unwrap().address);
    }
    #[test]fn changed_bytes_reject_stale_handle(){
        let a=Catalog::open(Architecture::X64,0,CODE).unwrap();
        let h=a.handle(a.symbols()[0].local).unwrap();
        let mut bytes=CODE.to_vec();bytes[1]=9;
        let b=Catalog::open(Architecture::X64,0,&bytes).unwrap();
        assert_eq!(b.resolve(&h),Err(Error::Stale));
    }
    #[test]fn address_and_architecture_are_identity_components(){
        let bytes=[0xb8,1,0,0,0];
        let a=Catalog::open(Architecture::X64,0,&bytes).unwrap();
        let h=a.handle(a.symbols()[0].local).unwrap();
        for (arch,pc) in [(Architecture::X64,1),(Architecture::X86,0)]{
            assert_eq!(Catalog::open(arch,pc,&bytes).unwrap().resolve(&h),Err(Error::Stale));
        }
    }
    #[test]fn block_namespace_is_distinct(){
        let c=Catalog::open(Architecture::X64,0,CODE).unwrap();
        let v=c.handle(c.symbols()[0].local).unwrap();
        let b=c.handle(LocalSymbol::Block(0)).unwrap();
        assert_ne!(v,b);assert_eq!(c.resolve(&b).unwrap().storage,None);
        assert_eq!(c.handle(LocalSymbol::Block(usize::MAX)),Err(Error::Missing));
    }
    #[test]fn opaque_symbols_are_retained(){
        let c=Catalog::open(Architecture::X64,0,&[0xb8,1,0,0,0,0x01,0xd8]).unwrap();
        assert!(c.symbols().iter().any(|s|matches!(s.origin,Origin::Opaque{row:1})));
    }
    #[test]fn snapshot_owns_bytes(){
        let mut bytes=CODE.to_vec();let c=Catalog::open(Architecture::X64,0,&bytes).unwrap();
        bytes[1]=99;assert_eq!(c.window().bytes(),CODE);
    }
}
