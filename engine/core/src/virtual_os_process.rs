//! 124B: owned virtual process records and resource accounting.
//! A running record is a declared model state, not a running native
//! process or a connected CPU execution session. No host PIDs or handles.
//! Reservations remain charged until explicit reap, including exited records.
use crate::virtual_os_kernel as kernel;
use std::{collections::BTreeMap,sync::Arc};
pub const MAX_NAME:usize=64;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum State{Created,Running,Suspended,Exited(i32)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Name,Capacity,Foreign,Missing,State,Phase,Overflow,Kernel(kernel::Error)}
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,id:u64}
impl Handle{pub fn id(&self)->u64{self.id}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Process{pub id:u64,pub name:String,pub state:State,pub memory_bytes:u64,pub created_tick:u64,pub changed_tick:u64}
struct Record{process:Process,reservation:kernel::Reservation}
pub struct Manager{
    owner:Arc<()>,kernel:kernel::Kernel,capacity:usize,next_id:u64,records:BTreeMap<u64,Record>,
}
impl Manager{
    pub fn open(profile:kernel::Profile,limits:kernel::Limits,capacity:usize)->Result<Self,Error>{
        if capacity==0||capacity>kernel::MAX_PROCESSES as usize||
            capacity>limits.reservations||capacity>limits.resources.processes as usize{return Err(Error::Limits)}
        let kernel=kernel::Kernel::open(profile,limits).map_err(Error::Kernel)?;
        Ok(Self{owner:Arc::new(()),kernel,capacity,next_id:1,records:BTreeMap::new()})
    }
    pub fn status(&self)->kernel::Status{self.kernel.status()}
    // Internal scheduler integration; the public process API never exposes
    // a mutable kernel or permits unrelated reservation manipulation.
    pub(crate) fn reserve_thread(&mut self,h:&Handle)->Result<kernel::Reservation,Error>{
        if !matches!(self.inspect(h)?.state,State::Created|State::Running|State::Suspended){return Err(Error::State)}
        self.kernel.reserve(kernel::Resources{threads:1,..kernel::Resources::default()}).map_err(Error::Kernel)
    }
    pub(crate) fn release_thread(&mut self,r:&kernel::Reservation)->Result<(),Error>{
        self.kernel.release(r).map_err(Error::Kernel)
    }
    pub(crate) fn reserve_storage(&mut self,bytes:u64)->Result<kernel::Reservation,Error>{
        self.kernel.reserve(kernel::Resources{file_bytes:bytes,..kernel::Resources::default()}).map_err(Error::Kernel)
    }
    pub(crate) fn release_storage(&mut self,r:&kernel::Reservation)->Result<(),Error>{
        self.kernel.release(r).map_err(Error::Kernel)
    }
    pub fn advance(&mut self,ticks:u64)->Result<u64,Error>{self.kernel.advance(ticks).map_err(Error::Kernel)}
    pub fn create(&mut self,name:&str,memory_bytes:u64)->Result<Handle,Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        if name.is_empty()||name.len()>MAX_NAME||!name.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'))||
            !name.as_bytes()[0].is_ascii_alphanumeric(){return Err(Error::Name)}
        if memory_bytes==0{return Err(Error::Limits)}
        if self.records.len()>=self.capacity{return Err(Error::Capacity)}
        let id=self.next_id;let next=id.checked_add(1).ok_or(Error::Overflow)?;
        let tick=self.status().tick;
        let reservation=self.kernel.reserve(kernel::Resources{processes:1,memory_bytes,..kernel::Resources::default()}).map_err(Error::Kernel)?;
        let process=Process{id,name:name.to_owned(),state:State::Created,memory_bytes,created_tick:tick,changed_tick:tick};
        self.records.insert(id,Record{process,reservation});self.next_id=next;
        Ok(Handle{owner:self.owner.clone(),id})
    }
    fn record(&self,h:&Handle)->Result<&Record,Error>{
        if !Arc::ptr_eq(&self.owner,&h.owner){return Err(Error::Foreign)}
        self.records.get(&h.id).ok_or(Error::Missing)
    }
    pub fn inspect(&self,h:&Handle)->Result<&Process,Error>{Ok(&self.record(h)?.process)}
    pub fn list(&self)->Vec<Process>{self.records.values().map(|r|r.process.clone()).collect()}
    fn transition(&mut self,h:&Handle,from:State,to:State,requires_running:bool)->Result<(),Error>{
        if self.record(h)?.process.state!=from{return Err(Error::State)}
        let s=self.status();
        if requires_running&&s.phase!=kernel::Phase::Running{return Err(Error::Phase)}
        let r=self.records.get_mut(&h.id).ok_or(Error::Missing)?;
        r.process.state=to;r.process.changed_tick=s.tick;Ok(())
    }
    pub fn start(&mut self,h:&Handle)->Result<(),Error>{self.transition(h,State::Created,State::Running,true)}
    pub fn suspend(&mut self,h:&Handle)->Result<(),Error>{self.transition(h,State::Running,State::Suspended,false)}
    pub fn resume(&mut self,h:&Handle)->Result<(),Error>{self.transition(h,State::Suspended,State::Running,true)}
    /// Explicit model termination, not observation of native exit.
    pub fn exit(&mut self,h:&Handle,code:i32)->Result<(),Error>{
        let state=self.record(h)?.process.state;
        if matches!(state,State::Exited(_)){return Err(Error::State)}
        self.transition(h,state,State::Exited(code),false)
    }
    /// Reap only exited records. Return the last record and release its
    /// exact reservation. Failed reaps leave records and quotas intact.
    pub fn reap(&mut self,h:&Handle)->Result<Process,Error>{
        let r=self.record(h)?;
        if !matches!(r.process.state,State::Exited(_)){return Err(Error::State)}
        let reservation=r.reservation.clone();let process=r.process.clone();
        self.kernel.release(&reservation).map_err(Error::Kernel)?;
        self.records.remove(&h.id);Ok(process)
    }
    pub fn begin_shutdown(&mut self)->Result<(),Error>{self.kernel.begin_shutdown().map_err(Error::Kernel)}
    pub fn finish_shutdown(&mut self)->Result<(),Error>{self.kernel.finish_shutdown().map_err(Error::Kernel)}
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::instruction_route::Architecture;
    fn profile()->kernel::Profile{kernel::Profile{guest:kernel::Guest::LinuxModel,architecture:Architecture::X64}}
    fn limits()->kernel::Limits{kernel::Limits{reservations:8,resources:kernel::Resources{processes:3,threads:8,memory_bytes:1024,file_bytes:1024}}}
    fn manager()->Manager{Manager::open(profile(),limits(),3).unwrap()}
    #[test]fn lifecycle_uses_logical_ticks_and_reaps_exact_reservation(){
        let mut m=manager();let h=m.create("fixture",256).unwrap();
        assert_eq!(m.inspect(&h).unwrap().state,State::Created);
        m.advance(2).unwrap();m.start(&h).unwrap();m.advance(3).unwrap();m.suspend(&h).unwrap();
        assert_eq!(m.inspect(&h).unwrap().changed_tick,5);
        m.resume(&h).unwrap();m.advance(1).unwrap();m.exit(&h,7).unwrap();
        assert_eq!(m.status().reserved.memory_bytes,256);
        let p=m.reap(&h).unwrap();assert_eq!(p.state,State::Exited(7));assert_eq!(p.changed_tick,6);
        assert_eq!(m.status().reserved,kernel::Resources::default());assert_eq!(m.inspect(&h),Err(Error::Missing));
    }
    #[test]fn illegal_transitions_do_not_mutate(){
        let mut m=manager();let h=m.create("test",128).unwrap();let p=m.inspect(&h).unwrap().clone();
        assert_eq!(m.resume(&h),Err(Error::State));assert_eq!(m.suspend(&h),Err(Error::State));assert_eq!(m.reap(&h),Err(Error::State));
        assert_eq!(m.inspect(&h),Ok(&p));m.start(&h).unwrap();assert_eq!(m.start(&h),Err(Error::State));
        m.exit(&h,0).unwrap();assert_eq!(m.exit(&h,1),Err(Error::State));assert_eq!(m.resume(&h),Err(Error::State));
    }
    #[test]fn memory_quota_failure_does_not_consume_id_or_record(){
        let mut m=manager();let a=m.create("a",800).unwrap();let before=m.status();
        assert!(matches!(m.create("b",225),Err(Error::Kernel(kernel::Error::Budget))));
        assert_eq!(m.status(),before);let b=m.create("b",224).unwrap();assert_eq!((a.id(),b.id()),(1,2));
        assert_eq!(m.status().reserved.memory_bytes,1024);
    }
    #[test]fn exited_records_remain_bounded_until_reaped(){
        let mut m=manager();let a=m.create("a",1).unwrap();m.create("b",1).unwrap();m.create("c",1).unwrap();
        m.exit(&a,0).unwrap();assert!(matches!(m.create("d",1),Err(Error::Capacity)));
        m.reap(&a).unwrap();let d=m.create("d",1).unwrap();assert_eq!(d.id(),4);
        assert_eq!(m.list().iter().map(|p|p.id).collect::<Vec<_>>(),vec![2,3,4]);
    }
    #[test]fn foreign_and_stale_handles_are_rejected(){
        let mut a=manager();let mut b=manager();let x=a.create("x",1).unwrap();let y=b.create("y",1).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.start(&y),Err(Error::Foreign));assert_eq!(a.inspect(&y),Err(Error::Foreign));
        a.exit(&x,0).unwrap();a.reap(&x).unwrap();assert_eq!(a.start(&x),Err(Error::Missing));
        assert_eq!(b.inspect(&y).unwrap().state,State::Created);
    }
    #[test]fn draining_requires_exit_and_reap_and_blocks_restart(){
        let mut m=manager();let a=m.create("a",1).unwrap();let b=m.create("b",1).unwrap();
        m.start(&a).unwrap();m.suspend(&a).unwrap();m.begin_shutdown().unwrap();
        assert_eq!(m.resume(&a),Err(Error::Phase));assert_eq!(m.start(&b),Err(Error::Phase));
        assert!(matches!(m.create("c",1),Err(Error::Phase)));
        assert_eq!(m.finish_shutdown(),Err(Error::Kernel(kernel::Error::Outstanding)));
        m.exit(&a,0).unwrap();m.exit(&b,-1).unwrap();m.reap(&a).unwrap();m.reap(&b).unwrap();
        m.finish_shutdown().unwrap();assert_eq!(m.status().phase,kernel::Phase::Stopped);
    }
    #[test]fn names_are_labels_not_paths_and_empty_memory_rejected(){
        let mut m=manager();for n in ["","../x","a/b","a\\b","a:b",".","a b","é"]{
            assert!(matches!(m.create(n,1),Err(Error::Name)));
        }
        assert!(matches!(m.create("a",0),Err(Error::Limits)));
        assert!(matches!(m.create(&"a".repeat(MAX_NAME+1),1),Err(Error::Name)));
        assert_eq!(m.create("fixture-01.bin",1).unwrap().id(),1);
    }
    #[test]fn capacity_must_fit_kernel_limits(){
        for capacity in [0,4,kernel::MAX_PROCESSES as usize+1]{
            assert!(matches!(Manager::open(profile(),limits(),capacity),Err(Error::Limits)));
        }
    }
    #[test]fn id_overflow_is_atomic(){
        let mut m=manager();m.next_id=u64::MAX;let before=m.status();
        assert!(matches!(m.create("x",1),Err(Error::Overflow)));assert_eq!(m.status(),before);assert!(m.list().is_empty());
    }
}
