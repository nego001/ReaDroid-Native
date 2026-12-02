//! 124C: deterministic cooperative scheduling of virtual thread records.
//! Dispatch charges logical ticks, not native CPU time. No host threads,
//! instruction execution, preemption, host handles or OS scheduler access.
//! The scheduler owns its process manager; no mutable bypass is exposed.
use crate::{virtual_os_kernel as kernel,virtual_os_process as process,virtual_os_vfs as vfs};
use std::{collections::BTreeMap,sync::Arc};
pub const MAX_QUANTUM:u64=1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum State{Ready,Blocked,Exited(i32)}
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,id:u64}
impl Handle{pub fn id(&self)->u64{self.id}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Thread{pub id:u64,pub process_id:u64,pub state:State,pub dispatched_ticks:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Dispatch{pub thread:u64,pub process:u64,pub ticks:u64,pub start:u64,pub end:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Capacity,Foreign,Missing,State,Phase,Outstanding,Quantum,Overflow,Process(process::Error),Storage(vfs::Error),Mounted,NotMounted}
struct Record{thread:Thread,parent:process::Handle,reservation:kernel::Reservation}
pub struct Scheduler{
    owner:Arc<()>,processes:process::Manager,capacity:usize,next_id:u64,last:Option<u64>,records:BTreeMap<u64,Record>,volume:Option<(vfs::Tree,kernel::Reservation)>,
}
impl Scheduler{
    pub fn open(profile:kernel::Profile,limits:kernel::Limits,process_capacity:usize,thread_capacity:usize)->Result<Self,Error>{
        if thread_capacity==0||thread_capacity>kernel::MAX_THREADS as usize||
            thread_capacity>limits.resources.threads as usize||thread_capacity>limits.reservations{return Err(Error::Limits)}
        let processes=process::Manager::open(profile,limits,process_capacity).map_err(Error::Process)?;
        Ok(Self{owner:Arc::new(()),processes,capacity:thread_capacity,next_id:1,last:None,records:BTreeMap::new(),volume:None})
    }
    pub fn status(&self)->kernel::Status{self.processes.status()}
    /// A mounted volume reserves its full configured byte capacity in the
    /// same kernel as processes and threads. Actual used bytes are separate.
    pub fn mount_volume(&mut self,limits:vfs::Limits)->Result<(),Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        if self.volume.is_some(){return Err(Error::Mounted)}
        let tree=vfs::Tree::new(limits).map_err(Error::Storage)?;
        let r=self.processes.reserve_storage(limits.bytes as u64).map_err(Error::Process)?;
        self.volume=Some((tree,r));Ok(())
    }
    fn tree(&self)->Result<&vfs::Tree,Error>{self.volume.as_ref().map(|v|&v.0).ok_or(Error::NotMounted)}
    fn tree_mut(&mut self,admission:bool)->Result<&mut vfs::Tree,Error>{
        let phase=self.status().phase;
        if phase==kernel::Phase::Stopped||(admission&&phase!=kernel::Phase::Running){return Err(Error::Phase)}
        self.volume.as_mut().map(|v|&mut v.0).ok_or(Error::NotMounted)
    }
    pub fn volume_usage(&self)->Result<vfs::Usage,Error>{Ok(self.tree()?.usage())}
    pub fn mkdir(&mut self,path:&str)->Result<(),Error>{self.tree_mut(true)?.mkdir(path).map_err(Error::Storage)}
    pub fn create_file(&mut self,path:&str,bytes:&[u8])->Result<(),Error>{self.tree_mut(true)?.create(path,bytes).map_err(Error::Storage)}
    pub fn replace_file(&mut self,path:&str,bytes:&[u8])->Result<(),Error>{self.tree_mut(true)?.replace(path,bytes).map_err(Error::Storage)}
    pub fn read_file(&self,path:&str,offset:usize,length:usize)->Result<&[u8],Error>{self.tree()?.read(path,offset,length).map_err(Error::Storage)}
    pub fn list_directory(&self,path:&str)->Result<Vec<vfs::Entry>,Error>{self.tree()?.list(path).map_err(Error::Storage)}
    pub fn remove_path(&mut self,path:&str)->Result<(),Error>{self.tree_mut(false)?.remove(path).map_err(Error::Storage)}
    pub fn unmount_volume(&mut self)->Result<(),Error>{
        let (tree,r)=self.volume.as_ref().ok_or(Error::NotMounted)?;
        if !tree.empty(){return Err(Error::Outstanding)}
        let r=r.clone();self.processes.release_storage(&r).map_err(Error::Process)?;
        self.volume=None;Ok(())
    }
    pub fn create_process(&mut self,name:&str,memory:u64)->Result<process::Handle,Error>{self.processes.create(name,memory).map_err(Error::Process)}
    pub fn inspect_process(&self,h:&process::Handle)->Result<&process::Process,Error>{self.processes.inspect(h).map_err(Error::Process)}
    pub fn start_process(&mut self,h:&process::Handle)->Result<(),Error>{self.processes.start(h).map_err(Error::Process)}
    pub fn suspend_process(&mut self,h:&process::Handle)->Result<(),Error>{self.processes.suspend(h).map_err(Error::Process)}
    pub fn resume_process(&mut self,h:&process::Handle)->Result<(),Error>{self.processes.resume(h).map_err(Error::Process)}
    /// Process exit explicitly terminates every nonterminal child, but
    /// preserves earlier thread exit codes and reservations until reaping.
    pub fn exit_process(&mut self,h:&process::Handle,code:i32)->Result<(),Error>{
        self.processes.exit(h,code).map_err(Error::Process)?;
        for r in self.records.values_mut(){
            if r.thread.process_id==h.id()&&!matches!(r.thread.state,State::Exited(_)){r.thread.state=State::Exited(code)}
        }
        Ok(())
    }
    pub fn reap_process(&mut self,h:&process::Handle)->Result<process::Process,Error>{
        self.inspect_process(h)?;
        if self.records.values().any(|r|r.thread.process_id==h.id()){return Err(Error::Outstanding)}
        self.processes.reap(h).map_err(Error::Process)
    }
    pub fn create_thread(&mut self,parent:&process::Handle)->Result<Handle,Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        self.inspect_process(parent)?;
        if self.records.len()>=self.capacity{return Err(Error::Capacity)}
        let id=self.next_id;let next=id.checked_add(1).ok_or(Error::Overflow)?;
        let reservation=self.processes.reserve_thread(parent).map_err(Error::Process)?;
        let thread=Thread{id,process_id:parent.id(),state:State::Ready,dispatched_ticks:0};
        self.records.insert(id,Record{thread,parent:parent.clone(),reservation});self.next_id=next;
        Ok(Handle{owner:self.owner.clone(),id})
    }
    fn record(&self,h:&Handle)->Result<&Record,Error>{
        if !Arc::ptr_eq(&self.owner,&h.owner){return Err(Error::Foreign)}
        self.records.get(&h.id).ok_or(Error::Missing)
    }
    pub fn inspect(&self,h:&Handle)->Result<Thread,Error>{Ok(self.record(h)?.thread)}
    pub fn list(&self)->Vec<Thread>{self.records.values().map(|r|r.thread).collect()}
    fn transition(&mut self,h:&Handle,from:State,to:State)->Result<(),Error>{
        if self.record(h)?.thread.state!=from{return Err(Error::State)}
        self.records.get_mut(&h.id).ok_or(Error::Missing)?.thread.state=to;Ok(())
    }
    pub fn block(&mut self,h:&Handle)->Result<(),Error>{self.transition(h,State::Ready,State::Blocked)}
    pub fn wake(&mut self,h:&Handle)->Result<(),Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        self.transition(h,State::Blocked,State::Ready)
    }
    pub fn exit_thread(&mut self,h:&Handle,code:i32)->Result<(),Error>{
        let state=self.record(h)?.thread.state;
        if matches!(state,State::Exited(_)){return Err(Error::State)}
        self.transition(h,state,State::Exited(code))
    }
    pub fn reap_thread(&mut self,h:&Handle)->Result<Thread,Error>{
        let r=self.record(h)?;
        if !matches!(r.thread.state,State::Exited(_)){return Err(Error::State)}
        let thread=r.thread;let reservation=r.reservation.clone();
        self.processes.release_thread(&reservation).map_err(Error::Process)?;
        self.records.remove(&h.id);Ok(thread)
    }
    fn eligible(&self,r:&Record)->bool{
        r.thread.state==State::Ready&&self.processes.inspect(&r.parent).is_ok_and(|p|p.state==process::State::Running)
    }
    /// Stable round robin by nonrecycled thread ID. A suspended or created
    /// process cannot receive a dispatch. Idle does not advance the clock.
    pub fn dispatch(&mut self,ticks:u64)->Result<Option<Dispatch>,Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        if ticks==0||ticks>MAX_QUANTUM{return Err(Error::Quantum)}
        let chosen=self.records.iter().find(|(id,r)|self.last.is_none_or(|last|**id>last)&&self.eligible(r))
            .or_else(||self.records.iter().find(|(_,r)|self.eligible(r)));
        let Some((&id,r))=chosen else{return Ok(None)};
        let process=r.thread.process_id;
        let total=r.thread.dispatched_ticks.checked_add(ticks).ok_or(Error::Overflow)?;
        let start=self.status().tick;let end=start.checked_add(ticks).ok_or(Error::Overflow)?;
        self.processes.advance(ticks).map_err(Error::Process)?;
        self.records.get_mut(&id).ok_or(Error::Missing)?.thread.dispatched_ticks=total;
        self.last=Some(id);Ok(Some(Dispatch{thread:id,process,ticks,start,end}))
    }
    pub fn begin_shutdown(&mut self)->Result<(),Error>{self.processes.begin_shutdown().map_err(Error::Process)}
    pub fn finish_shutdown(&mut self)->Result<(),Error>{
        if !self.records.is_empty(){return Err(Error::Outstanding)}
        self.processes.finish_shutdown().map_err(Error::Process)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::instruction_route::Architecture;
    fn profile()->kernel::Profile{kernel::Profile{guest:kernel::Guest::LinuxModel,architecture:Architecture::X64}}
    fn limits()->kernel::Limits{kernel::Limits{reservations:8,resources:kernel::Resources{processes:3,threads:4,memory_bytes:1024,file_bytes:0}}}
    fn scheduler()->Scheduler{Scheduler::open(profile(),limits(),3,4).unwrap()}
    #[test]fn stable_round_robin_and_exact_logical_ticks(){
        let mut s=scheduler();let p=s.create_process("p",128).unwrap();let q=s.create_process("q",128).unwrap();
        s.start_process(&p).unwrap();s.start_process(&q).unwrap();
        let a=s.create_thread(&p).unwrap();let b=s.create_thread(&q).unwrap();let c=s.create_thread(&p).unwrap();
        for (i,id) in [a.id(),b.id(),c.id(),a.id()].into_iter().enumerate(){
            let d=s.dispatch(3).unwrap().unwrap();assert_eq!((d.thread,d.start,d.end),(id,i as u64*3,i as u64*3+3));
        }
        assert_eq!(s.inspect(&a).unwrap().dispatched_ticks,6);assert_eq!(s.status().tick,12);
    }
    #[test]fn created_suspended_and_blocked_tasks_not_eligible(){
        let mut s=scheduler();let p=s.create_process("p",1).unwrap();let t=s.create_thread(&p).unwrap();
        assert_eq!(s.dispatch(1),Ok(None));s.start_process(&p).unwrap();s.block(&t).unwrap();
        assert_eq!(s.dispatch(1),Ok(None));s.wake(&t).unwrap();s.suspend_process(&p).unwrap();
        assert_eq!(s.dispatch(1),Ok(None));s.resume_process(&p).unwrap();
        assert_eq!(s.dispatch(1).unwrap().unwrap().thread,t.id());assert_eq!(s.status().tick,1);
    }
    #[test]fn process_exit_cascades_but_preserves_prior_exit_codes(){
        let mut s=scheduler();let p=s.create_process("p",64).unwrap();
        let a=s.create_thread(&p).unwrap();let b=s.create_thread(&p).unwrap();s.exit_thread(&a,9).unwrap();s.block(&b).unwrap();
        s.exit_process(&p,7).unwrap();assert_eq!(s.inspect(&a).unwrap().state,State::Exited(9));
        assert_eq!(s.inspect(&b).unwrap().state,State::Exited(7));assert_eq!(s.status().reserved.threads,2);
        assert_eq!(s.reap_process(&p),Err(Error::Outstanding));s.reap_thread(&a).unwrap();s.reap_thread(&b).unwrap();
        s.reap_process(&p).unwrap();assert_eq!(s.status().reserved,kernel::Resources::default());
    }
    #[test]fn capacity_and_reap_keep_ids_monotonic(){
        let mut s=scheduler();let p=s.create_process("p",1).unwrap();let a=s.create_thread(&p).unwrap();
        for _ in 0..3{s.create_thread(&p).unwrap();}
        assert!(matches!(s.create_thread(&p),Err(Error::Capacity)));
        s.exit_thread(&a,0).unwrap();assert!(matches!(s.create_thread(&p),Err(Error::Capacity)));
        s.reap_thread(&a).unwrap();assert_eq!(s.create_thread(&p).unwrap().id(),5);assert_eq!(s.inspect(&a),Err(Error::Missing));
    }
    #[test]fn shared_kernel_reservation_budget_is_atomic(){
        let mut l=limits();l.reservations=2;let mut s=Scheduler::open(profile(),l,2,2).unwrap();
        let p=s.create_process("p",1).unwrap();let a=s.create_thread(&p).unwrap();let before=s.status();
        assert!(matches!(s.create_thread(&p),Err(Error::Process(process::Error::Kernel(kernel::Error::Capacity)))));
        assert_eq!(s.status(),before);s.exit_thread(&a,0).unwrap();s.reap_thread(&a).unwrap();
        assert_eq!(s.create_thread(&p).unwrap().id(),2);
    }
    #[test]fn foreign_process_and_thread_handles_fail(){
        let mut a=scheduler();let mut b=scheduler();let p=a.create_process("a",1).unwrap();let q=b.create_process("b",1).unwrap();
        let x=a.create_thread(&p).unwrap();let y=b.create_thread(&q).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.inspect(&y),Err(Error::Foreign));
        assert!(matches!(a.create_thread(&q),Err(Error::Process(process::Error::Foreign))));
        assert_eq!(a.exit_process(&q,0),Err(Error::Process(process::Error::Foreign)));
        assert_eq!(a.inspect(&x).unwrap().state,State::Ready);
    }
    #[test]fn draining_prevents_dispatch_and_requires_child_cleanup(){
        let mut s=scheduler();let p=s.create_process("p",1).unwrap();let t=s.create_thread(&p).unwrap();s.start_process(&p).unwrap();s.block(&t).unwrap();
        s.begin_shutdown().unwrap();assert_eq!(s.dispatch(1),Err(Error::Phase));assert_eq!(s.wake(&t),Err(Error::Phase));
        assert!(matches!(s.create_thread(&p),Err(Error::Phase)));assert_eq!(s.finish_shutdown(),Err(Error::Outstanding));
        s.exit_process(&p,0).unwrap();s.reap_thread(&t).unwrap();s.reap_process(&p).unwrap();s.finish_shutdown().unwrap();
        assert_eq!(s.status().phase,kernel::Phase::Stopped);
    }
    #[test]fn invalid_quantum_and_overflow_never_dispatch(){
        let mut s=scheduler();let p=s.create_process("p",1).unwrap();let t=s.create_thread(&p).unwrap();s.start_process(&p).unwrap();
        assert_eq!(s.dispatch(0),Err(Error::Quantum));assert_eq!(s.dispatch(MAX_QUANTUM+1),Err(Error::Quantum));
        s.processes.advance(u64::MAX).unwrap();assert_eq!(s.dispatch(1),Err(Error::Overflow));
        assert_eq!(s.inspect(&t).unwrap().dispatched_ticks,0);assert_eq!(s.last,None);
    }
    #[test]fn terminal_and_invalid_transitions_are_atomic(){
        let mut s=scheduler();let p=s.create_process("p",1).unwrap();let t=s.create_thread(&p).unwrap();
        assert_eq!(s.wake(&t),Err(Error::State));assert_eq!(s.reap_thread(&t),Err(Error::State));
        s.exit_process(&p,0).unwrap();assert_eq!(s.block(&t),Err(Error::State));
        assert!(matches!(s.create_thread(&p),Err(Error::Process(process::Error::State))));
        assert_eq!(s.inspect(&t).unwrap().state,State::Exited(0));
    }

    #[test]fn volume_reserves_shared_capacity_and_releases_only_when_empty(){
        let mut l=limits();l.resources.file_bytes=16;l.reservations=3;
        let mut s=Scheduler::open(profile(),l,2,2).unwrap();
        let p=s.create_process("p",1).unwrap();
        s.mount_volume(vfs::Limits{nodes:8,bytes:16}).unwrap();
        let t=s.create_thread(&p).unwrap();
        assert_eq!(s.status().reserved.file_bytes,16);
        assert!(matches!(s.create_thread(&p),Err(Error::Process(process::Error::Kernel(kernel::Error::Capacity)))));
        s.mkdir("/app").unwrap();s.create_file("/app/a",&[1,2]).unwrap();
        assert_eq!(s.volume_usage(),Ok(vfs::Usage{nodes:3,bytes:2}));
        assert_eq!(s.unmount_volume(),Err(Error::Outstanding));
        s.remove_path("/app/a").unwrap();s.remove_path("/app").unwrap();s.unmount_volume().unwrap();
        assert_eq!(s.status().reserved.file_bytes,0);assert_eq!(s.volume_usage(),Err(Error::NotMounted));
        assert_eq!(s.inspect(&t).unwrap().state,State::Ready);
    }
    #[test]fn mount_quota_and_draining_cleanup_are_atomic(){
        let mut l=limits();l.resources.file_bytes=8;
        let mut s=Scheduler::open(profile(),l,3,4).unwrap();let before=s.status();
        assert_eq!(s.mount_volume(vfs::Limits{nodes:4,bytes:9}),Err(Error::Process(process::Error::Kernel(kernel::Error::Budget))));
        assert_eq!(s.status(),before);s.mount_volume(vfs::Limits{nodes:4,bytes:8}).unwrap();
        s.create_file("/data",&[7]).unwrap();s.begin_shutdown().unwrap();
        assert_eq!(s.create_file("/new",&[]),Err(Error::Phase));
        assert_eq!(s.replace_file("/data",&[8]),Err(Error::Phase));
        assert_eq!(s.read_file("/data",0,1),Ok(&[7][..]));assert!(s.finish_shutdown().is_err());
        s.remove_path("/data").unwrap();s.unmount_volume().unwrap();s.finish_shutdown().unwrap();
        assert_eq!(s.status().phase,kernel::Phase::Stopped);
    }
    #[test]fn volumes_are_independent_and_mount_is_exclusive(){
        let mut l=limits();l.resources.file_bytes=8;
        let mut a=Scheduler::open(profile(),l,3,4).unwrap();let mut b=Scheduler::open(profile(),l,3,4).unwrap();
        let v=vfs::Limits{nodes:4,bytes:8};a.mount_volume(v).unwrap();b.mount_volume(v).unwrap();
        assert_eq!(a.mount_volume(v),Err(Error::Mounted));a.create_file("/a",&[1]).unwrap();b.create_file("/a",&[2]).unwrap();
        assert_eq!(a.read_file("/a",0,1),Ok(&[1][..]));assert_eq!(b.read_file("/a",0,1),Ok(&[2][..]));
    }
}
