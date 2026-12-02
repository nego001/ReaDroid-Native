//! Experimental 122E: read-only observations of an owned fixture machine.
//! No host/process address interpretation, external memory access or writes.
//! Capture budget limits bytes copied by this inspector, not total caller RAM.
use crate::runtime_fixture_machine as fixture;
use std::sync::Arc;
pub const MAX_WINDOW:usize=4096;
pub const MAX_CAPTURE_BYTES:usize=1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Range,Identity,Order,Window,Overflow}
pub struct Capture{
    identity:Arc<()>,sequence:u64,offset:usize,bytes:Vec<u8>,state:fixture::Snapshot,
}
impl Capture{
    pub fn sequence(&self)->u64{self.sequence}
    pub fn offset(&self)->usize{self.offset}
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn state(&self)->fixture::Snapshot{self.state}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Change{pub offset:usize,pub before:u8,pub after:u8}
#[derive(Debug,PartialEq,Eq)]
pub struct Difference{pub earlier_sequence:u64,pub later_sequence:u64,pub earlier_step:u64,pub later_step:u64,pub changes:Vec<Change>}
pub struct Inspector{
    machine:fixture::Machine,identity:Arc<()>,remaining:usize,next_sequence:u64,
}
impl Inspector{
    pub fn open(machine:fixture::Machine,budget:usize)->Result<Self,Error>{
        if budget==0||budget>MAX_CAPTURE_BYTES{return Err(Error::Budget)}
        Ok(Self{machine,identity:Arc::new(()),remaining:budget,next_sequence:1})
    }
    pub fn state(&self)->fixture::Snapshot{self.machine.snapshot()}
    pub fn output(&self)->&[u8]{self.machine.output()}
    pub fn memory_len(&self)->usize{self.machine.memory_len()}
    pub fn remaining(&self)->usize{self.remaining}
    pub fn step(&mut self)->Result<fixture::Snapshot,fixture::Error>{self.machine.step()}
    pub fn run(&mut self)->Result<fixture::Snapshot,fixture::Error>{self.machine.run()}
    /// Capture bytes and execution state under one exclusive borrow.
    /// Failed requests consume neither budget nor sequence.
    pub fn capture(&mut self,offset:usize,length:usize)->Result<Capture,Error>{
        if length==0||length>MAX_WINDOW||length>self.remaining{return Err(Error::Budget)}
        let next=self.next_sequence.checked_add(1).ok_or(Error::Overflow)?;
        let view=self.machine.memory_window(offset,length).ok_or(Error::Range)?;
        let result=Capture{identity:self.identity.clone(),sequence:self.next_sequence,offset,bytes:view.to_vec(),state:self.machine.snapshot()};
        self.remaining-=length;self.next_sequence=next;
        Ok(result)
    }
    /// Only compare equally sized windows at the same address from this
    /// exact inspector instance, in increasing capture order. A delta is
    /// an observed difference, not a complete trace of intermediate stores.
    pub fn compare(&self,earlier:&Capture,later:&Capture)->Result<Difference,Error>{
        if !Arc::ptr_eq(&self.identity,&earlier.identity)||!Arc::ptr_eq(&self.identity,&later.identity){return Err(Error::Identity)}
        if earlier.sequence>=later.sequence||earlier.state.steps>later.state.steps{return Err(Error::Order)}
        if earlier.offset!=later.offset||earlier.bytes.len()!=later.bytes.len(){return Err(Error::Window)}
        let changes=earlier.bytes.iter().zip(&later.bytes).enumerate().filter_map(|(i,(&before,&after))|{
            (before!=after).then_some(Change{offset:earlier.offset+i,before,after})
        }).collect();
        Ok(Difference{earlier_sequence:earlier.sequence,later_sequence:later.sequence,earlier_step:earlier.state.steps,later_step:later.state.steps,changes})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Cancellation;
    use fixture::{Instruction::*,Limits,Machine,Status};
    fn inspector(budget:usize)->Inspector{
        let code=[Set{reg:0,value:0x12345678},Store{reg:0,offset:4},Load{reg:1,offset:4},Halt{code:0}];
        let machine=Machine::open(&code,Limits{memory:32,output:8,steps:16},Cancellation::default()).unwrap();
        Inspector::open(machine,budget).unwrap()
    }
    #[test]fn actual_store_observed_with_exact_little_endian_bytes(){
        let mut i=inspector(64);
        let before=i.capture(4,4).unwrap();
        assert_eq!(before.bytes(),&[0,0,0,0]);
        i.step().unwrap();i.step().unwrap();
        let after=i.capture(4,4).unwrap();
        assert_eq!(after.bytes(),&[0x78,0x56,0x34,0x12]);
        assert_eq!(after.state().steps,2);
        let d=i.compare(&before,&after).unwrap();
        assert_eq!(d.changes,vec![Change{offset:4,before:0,after:0x78},Change{offset:5,before:0,after:0x56},Change{offset:6,before:0,after:0x34},Change{offset:7,before:0,after:0x12}]);
        assert_eq!(before.bytes(),&[0,0,0,0]);
    }
    #[test]fn capture_does_not_mutate_machine(){
        let mut i=inspector(32);let before=i.state();let _=i.capture(0,32).unwrap();
        assert_eq!(i.state(),before);assert!(i.output().is_empty());assert_eq!(i.memory_len(),32);
    }
    #[test]fn bounds_and_overflow_leave_budget_and_sequence_unchanged(){
        let mut i=inspector(64);
        assert!(matches!(i.capture(31,2),Err(Error::Range)));
        assert!(matches!(i.capture(usize::MAX,1),Err(Error::Range)));
        assert!(matches!(i.capture(0,0),Err(Error::Budget)));
        assert_eq!(i.remaining(),64);let c=i.capture(31,1).unwrap();assert_eq!(c.sequence(),1);
    }
    #[test]fn cumulative_budget_enforced(){
        let mut i=inspector(8);i.capture(0,4).unwrap();i.capture(4,4).unwrap();
        assert_eq!(i.remaining(),0);assert!(matches!(i.capture(0,1),Err(Error::Budget)));
    }
    #[test]fn cross_instance_and_mismatched_windows_rejected(){
        let mut a=inspector(64);let mut b=inspector(64);
        let x=a.capture(0,4).unwrap();let y=b.capture(0,4).unwrap();
        assert!(matches!(a.compare(&x,&y),Err(Error::Identity)));
        let z=a.capture(4,4).unwrap();assert!(matches!(a.compare(&x,&z),Err(Error::Window)));
    }
    #[test]fn no_change_and_reverse_order(){
        let mut i=inspector(64);let a=i.capture(0,4).unwrap();let b=i.capture(0,4).unwrap();
        assert!(i.compare(&a,&b).unwrap().changes.is_empty());assert!(matches!(i.compare(&b,&a),Err(Error::Order)));
        assert!(matches!(i.compare(&a,&a),Err(Error::Order)));
    }
    #[test]fn terminal_capture_retains_actual_state(){
        let mut i=inspector(64);let s=i.run().unwrap();assert_eq!(s.status,Status::Exited(0));
        let c=i.capture(4,4).unwrap();assert_eq!(c.state(),s);assert_eq!(c.state().registers[1],0x12345678);
        assert_eq!(i.step(),Err(fixture::Error::Terminal));assert_eq!(i.state(),s);
    }
    #[test]fn max_window_and_invalid_budget(){
        let m=Machine::open(&[Halt{code:0}],Limits{memory:fixture::MAX_MEMORY,output:1,steps:1},Cancellation::default()).unwrap();
        let mut i=Inspector::open(m,MAX_CAPTURE_BYTES).unwrap();
        assert!(matches!(i.capture(0,MAX_WINDOW+1),Err(Error::Budget)));
        assert_eq!(i.capture(fixture::MAX_MEMORY-MAX_WINDOW,MAX_WINDOW).unwrap().bytes().len(),MAX_WINDOW);
        let m=Machine::open(&[Halt{code:0}],Limits{memory:1,output:1,steps:1},Cancellation::default()).unwrap();
        assert!(matches!(Inspector::open(m,0),Err(Error::Budget)));
    }
}
