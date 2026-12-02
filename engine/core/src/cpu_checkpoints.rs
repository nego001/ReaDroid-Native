//! 123I: revision-bound CPU checkpoints over an exclusively owned debugger.
//! The current executor never writes guest memory. The same immutable memory
//! and layout are retained by the session, not copied per checkpoint.
//! Breakpoint metadata, cancellation, faults and lifetime counters are not
//! rewound. This is not arbitrary process replay or general memory rollback.
use crate::{cpu_debugger as debug,cpu_state as cpu,cpu_address_space as mem,cpu_fault_engine as fault};
use std::{collections::BTreeMap,sync::Arc};
pub const MAX_CHECKPOINTS:usize=64;
pub const MAX_LIFETIME_ATTEMPTS:u64=1_000_000;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub checkpoints:usize,pub attempts:u64}
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,id:u64}
impl Handle{pub fn id(&self)->u64{self.id}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Capacity,Foreign,Missing,Stale,Fault,Cancelled,Budget,Overflow,Invariant,Debugger(debug::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct State{pub revision:u64,pub pc:u64,pub attempts:u64,pub committed:u64,pub checkpoints:usize,pub remaining_attempts:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Checkpoint{pub id:u64,pub captured_revision:u64,pub pc:u64,pub captured_attempts:u64,pub captured_committed:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Restoration{pub checkpoint:Checkpoint,pub before_revision:u64,pub after_revision:u64,pub previous_pc:u64,pub restored_pc:u64}
struct Saved{meta:Checkpoint,cpu:cpu::Cpu}
pub struct Timeline{
    owner:Arc<()>,debugger:debug::Debugger,limits:Limits,revision:u64,next_id:u64,records:BTreeMap<u64,Saved>,
}
impl Timeline{
    pub fn open(debugger:debug::Debugger,limits:Limits)->Result<Self,Error>{
        if limits.checkpoints==0||limits.checkpoints>MAX_CHECKPOINTS||
            limits.attempts==0||limits.attempts>MAX_LIFETIME_ATTEMPTS||debugger.attempts()>limits.attempts{return Err(Error::Limits)}
        Ok(Self{owner:Arc::new(()),debugger,limits,revision:1,next_id:1,records:BTreeMap::new()})
    }
    pub fn state(&self)->State{
        State{revision:self.revision,pc:self.debugger.state().pc(),attempts:self.debugger.attempts(),
            committed:self.debugger.committed(),checkpoints:self.records.len(),
            remaining_attempts:self.limits.attempts-self.debugger.attempts()}
    }
    pub fn cpu(&self)->&cpu::Cpu{self.debugger.state()}
    pub fn memory(&self)->&mem::AddressSpace{self.debugger.memory()}
    pub fn fault(&self)->Option<fault::Fault>{self.debugger.fault()}
    pub fn list(&self)->Vec<Checkpoint>{self.records.values().map(|s|s.meta).collect()}
    fn check_revision(&self,rev:u64)->Result<(),Error>{if rev!=self.revision{Err(Error::Stale)}else{Ok(())}}
    fn next_revision(&self,rev:u64)->Result<u64,Error>{self.check_revision(rev)?;rev.checked_add(1).ok_or(Error::Overflow)}
    fn saved(&self,h:&Handle)->Result<&Saved,Error>{
        if !Arc::ptr_eq(&self.owner,&h.owner){return Err(Error::Foreign)}
        self.records.get(&h.id).ok_or(Error::Missing)
    }
    fn ensure_clean(&self)->Result<(),Error>{
        if self.debugger.fault().is_some(){return Err(Error::Fault)}
        if self.debugger.cancelled(){return Err(Error::Cancelled)}
        Ok(())
    }
    /// Capture does not advance the execution revision. The unique handle
    /// correlates this immutable CPU state with this exact owned memory.
    pub fn capture(&mut self,rev:u64)->Result<Handle,Error>{
        self.check_revision(rev)?;self.ensure_clean()?;
        if self.records.len()>=self.limits.checkpoints{return Err(Error::Capacity)}
        let id=self.next_id;let next=id.checked_add(1).ok_or(Error::Overflow)?;
        let meta=Checkpoint{id,captured_revision:rev,pc:self.cpu().pc(),captured_attempts:self.debugger.attempts(),captured_committed:self.debugger.committed()};
        self.records.insert(id,Saved{meta,cpu:self.cpu().clone()});self.next_id=next;
        Ok(Handle{owner:self.owner.clone(),id})
    }
    pub fn inspect(&self,h:&Handle)->Result<&cpu::Cpu,Error>{Ok(&self.saved(h)?.cpu)}
    pub fn discard(&mut self,h:&Handle)->Result<(),Error>{
        self.saved(h)?;self.records.remove(&h.id);Ok(())
    }
    pub fn restore(&mut self,rev:u64,h:&Handle)->Result<Restoration,Error>{
        let next=self.next_revision(rev)?;self.ensure_clean()?;
        let saved=self.saved(h)?;let meta=saved.meta;let cpu=saved.cpu.clone();
        let previous_pc=self.cpu().pc();
        if !self.debugger.restore_cpu(&cpu){return Err(Error::Invariant)}
        self.revision=next;
        Ok(Restoration{checkpoint:meta,before_revision:rev,after_revision:next,previous_pc,restored_pc:cpu.pc()})
    }
    pub fn add_breakpoint(&mut self,pc:u64)->Result<bool,Error>{self.debugger.add_breakpoint(pc).map_err(Error::Debugger)}
    pub fn remove_breakpoint(&mut self,pc:u64)->bool{self.debugger.remove_breakpoint(pc)}
    pub fn acknowledge_fault(&mut self,rev:u64,attempt:u64)->Result<(),Error>{
        let next=self.next_revision(rev)?;
        self.debugger.acknowledge_fault(attempt).map_err(Error::Debugger)?;self.revision=next;Ok(())
    }
    pub fn step(&mut self,rev:u64)->Result<debug::Report,Error>{
        let next=self.next_revision(rev)?;
        if self.state().remaining_attempts==0{return Err(Error::Budget)}
        let before=self.debugger.attempts();let result=self.debugger.step();
        if self.debugger.attempts()!=before{self.revision=next}
        Ok(result)
    }
    /// Bound requested work by the remaining lifetime attempt budget. A
    /// rewind does not refund attempts; even a failing instruction counts.
    pub fn run(&mut self,rev:u64,quantum:usize)->Result<debug::Report,Error>{
        let next=self.next_revision(rev)?;
        if quantum==0||quantum>debug::MAX_QUANTUM{return Err(Error::Debugger(debug::Error::Quantum))}
        if quantum as u64>self.state().remaining_attempts{return Err(Error::Budget)}
        let before=self.debugger.attempts();
        let result=self.debugger.run(quantum).map_err(Error::Debugger)?;
        if self.debugger.attempts()!=before{self.revision=next}
        Ok(result)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::{instruction_route::Architecture as A,register_alias::Storage,Cancellation};
    const RX:mem::Permissions=mem::Permissions{read:true,write:false,execute:true};
    fn setup(bytes:&[u8],lengths:&[usize],cancel:Cancellation,limits:Limits)->Timeline{
        let mut m=mem::AddressSpace::new(A::X64,mem::Limits{regions:2,bytes:128}).unwrap();
        m.map_bytes(0x1000,bytes,RX).unwrap();
        let e=fault::Engine::open(cpu::Cpu::new(A::X64,0x1000).unwrap(),m).unwrap();
        let d=debug::Debugger::open(e,lengths,None,cancel).unwrap();
        Timeline::open(d,limits).unwrap()
    }
    fn timeline()->Timeline{setup(&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x90],&[5,5,1],Cancellation::default(),Limits{checkpoints:4,attempts:16})}
    #[test]fn rewind_and_replay_restore_exact_cpu_without_rewinding_counters(){
        let mut t=timeline();let a=t.capture(1).unwrap();t.step(1).unwrap();
        let b=t.capture(2).unwrap();let expected=t.cpu().clone();
        t.run(2,2).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(2));
        let r=t.restore(3,&b).unwrap();assert_eq!(r.previous_pc,0x100b);assert_eq!(r.restored_pc,0x1005);
        assert_eq!(*t.cpu(),expected);assert_eq!(t.state().committed,3);
        t.step(4).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(2));assert_eq!(t.state().committed,4);
        t.restore(5,&a).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(0));
        assert_eq!(t.state().attempts,4);
    }
    #[test]fn checkpoints_cannot_cross_session_or_reuse_removed_identity(){
        let mut a=timeline();let mut b=timeline();let x=a.capture(1).unwrap();let y=b.capture(1).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.restore(1,&y),Err(Error::Foreign));
        a.discard(&x).unwrap();assert_eq!(a.restore(1,&x),Err(Error::Missing));
        let z=a.capture(1).unwrap();assert_ne!(x.id(),z.id());assert_eq!(a.state().revision,1);
    }
    #[test]fn stale_revision_rejected_without_mutation(){
        let mut t=timeline();let h=t.capture(1).unwrap();t.step(1).unwrap();let before=t.state();
        assert_eq!(t.restore(1,&h),Err(Error::Stale));assert_eq!(t.run(1,1),Err(Error::Stale));assert!(matches!(t.capture(1),Err(Error::Stale)));
        assert_eq!(t.state(),before);
    }
    #[test]fn memory_and_breakpoint_configuration_not_rewound(){
        let mut t=timeline();let a=t.capture(1).unwrap();t.step(1).unwrap();
        t.add_breakpoint(0x1000).unwrap();t.restore(2,&a).unwrap();
        assert_eq!(t.run(3,1).unwrap().stop,debug::Stop::Breakpoint{pc:0x1000});
        assert_eq!(t.memory().read(0x1000,11),Ok(&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x90][..]));
        assert_eq!(t.state().revision,3);
    }
    #[test]fn checkpoint_limit_and_discard_are_exact(){
        let mut t=timeline();let a=t.capture(1).unwrap();for _ in 0..3{t.capture(1).unwrap();}
        assert!(matches!(t.capture(1),Err(Error::Capacity)));t.discard(&a).unwrap();
        assert_eq!(t.capture(1).unwrap().id(),5);assert_eq!(t.list().len(),4);
    }
    #[test]fn lifetime_attempts_never_refunded(){
        let mut t=setup(&[0x90],&[1],Cancellation::default(),Limits{checkpoints:2,attempts:2});
        let h=t.capture(1).unwrap();t.step(1).unwrap();t.restore(2,&h).unwrap();
        assert_eq!(t.run(3,2),Err(Error::Budget));t.step(3).unwrap();t.restore(4,&h).unwrap();
        assert_eq!(t.step(5),Err(Error::Budget));assert_eq!(t.state().remaining_attempts,0);
    }
    #[test]fn fault_requires_acknowledgement_before_restore(){
        let mut t=setup(&[0x90,0x01,0xd8],&[1,2],Cancellation::default(),Limits{checkpoints:2,attempts:8});
        let h=t.capture(1).unwrap();t.run(1,2).unwrap();
        let f=t.fault().unwrap();assert_eq!(t.state().attempts,2);assert_eq!(t.restore(2,&h),Err(Error::Fault));
        assert!(matches!(t.capture(2),Err(Error::Fault)));
        t.acknowledge_fault(2,f.attempt).unwrap();t.restore(3,&h).unwrap();
        assert_eq!(t.state().attempts,2);assert_eq!(t.state().committed,1);
    }
    #[test]fn cancellation_cannot_be_rewound(){
        let cancel=Cancellation::default();let mut t=setup(&[0x90],&[1],cancel.clone(),Limits{checkpoints:2,attempts:8});
        let h=t.capture(1).unwrap();cancel.cancel();
        assert_eq!(t.restore(1,&h),Err(Error::Cancelled));assert!(matches!(t.capture(1),Err(Error::Cancelled)));
        assert_eq!(t.step(1).unwrap().stop,debug::Stop::Cancelled);assert_eq!(t.state().revision,1);
    }
    #[test]fn revision_overflow_prevents_execution_and_restore(){
        let mut t=timeline();let h=t.capture(1).unwrap();t.revision=u64::MAX;
        assert_eq!(t.step(u64::MAX),Err(Error::Overflow));assert_eq!(t.restore(u64::MAX,&h),Err(Error::Overflow));
        assert_eq!(t.state().attempts,0);assert_eq!(t.cpu().pc(),0x1000);
    }
}
