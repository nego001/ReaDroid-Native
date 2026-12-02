//! 122G: bounded ownership of synchronous fixture sessions. There are no
//! native processes or background workers. Closing drops an owned machine,
//! not a claim that an external process has terminated.
//! Reservations account for logical payload capacity, not allocator overhead
//! or memory retained by a caller after exporting observations.
use crate::{Cancellation,runtime_fixture_machine as fixture,runtime_memory_inspector as memory,runtime_event_monitor as events};
use std::{collections::BTreeMap,sync::Arc,mem::size_of};
pub const MAX_SESSIONS:usize=16;
pub const MAX_RESERVED:usize=8*1024*1024;
pub const MAX_QUANTUM:usize=1024;
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,id:u64}
impl Handle{pub fn id(&self)->u64{self.id}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub sessions:usize,pub reserved_bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct SessionLimits{pub machine:fixture::Limits,pub capture_bytes:usize,pub events:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Usage{pub sessions:usize,pub reserved_bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Summary{pub id:u64,pub reserved_bytes:usize,pub state:fixture::Snapshot,pub cancellation_requested:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Budget,Overflow,Foreign,Missing,Terminal,Quantum,Machine(fixture::Error),Memory(memory::Error),Monitor(events::Error),Step(events::StepError)}
struct Entry{monitor:events::Monitor,cancel:Cancellation,reserved:usize}
pub struct Manager{owner:Arc<()>,next_id:u64,entries:BTreeMap<u64,Entry>,limits:Limits,reserved:usize}
impl Manager{
    pub fn new(limits:Limits)->Result<Self,Error>{
        if limits.sessions==0||limits.sessions>MAX_SESSIONS||limits.reserved_bytes==0||limits.reserved_bytes>MAX_RESERVED{return Err(Error::Limits)}
        Ok(Self{owner:Arc::new(()),next_id:1,entries:BTreeMap::new(),limits,reserved:0})
    }
    pub fn usage(&self)->Usage{Usage{sessions:self.entries.len(),reserved_bytes:self.reserved}}
    fn reservation(code:&[fixture::Instruction],l:SessionLimits)->Result<usize,Error>{
        if l.events==0||l.events>events::MAX_EVENTS||l.capture_bytes==0||l.capture_bytes>memory::MAX_CAPTURE_BYTES||
            l.machine.memory==0||l.machine.memory>fixture::MAX_MEMORY||l.machine.output==0||l.machine.output>fixture::MAX_OUTPUT||
            l.machine.steps==0||l.machine.steps>fixture::MAX_STEPS||code.is_empty()||code.len()>fixture::MAX_CODE{return Err(Error::Limits)}
        let code_bytes=code.len().checked_mul(size_of::<fixture::Instruction>()).ok_or(Error::Overflow)?;
        let event_bytes=l.events.checked_mul(size_of::<events::Event>()).ok_or(Error::Overflow)?;
        [l.machine.memory,l.machine.output,l.capture_bytes,code_bytes,event_bytes].into_iter()
            .try_fold(0usize,|a,b|a.checked_add(b).ok_or(Error::Overflow))
    }
    /// Reserve and validate before publishing a handle. A rejected open does
    /// not advance the ID or alter existing sessions.
    pub fn open(&mut self,code:&[fixture::Instruction],limits:SessionLimits)->Result<Handle,Error>{
        let reserved=Self::reservation(code,limits)?;
        let total=self.reserved.checked_add(reserved).ok_or(Error::Overflow)?;
        if self.entries.len()>=self.limits.sessions||total>self.limits.reserved_bytes{return Err(Error::Budget)}
        let next=self.next_id.checked_add(1).ok_or(Error::Overflow)?;
        let cancel=Cancellation::default();
        let machine=fixture::Machine::open(code,limits.machine,cancel.clone()).map_err(Error::Machine)?;
        let inspector=memory::Inspector::open(machine,limits.capture_bytes).map_err(Error::Memory)?;
        let monitor=events::Monitor::open(inspector,limits.events).map_err(Error::Monitor)?;
        let id=self.next_id;
        self.entries.insert(id,Entry{monitor,cancel,reserved});self.next_id=next;self.reserved=total;
        Ok(Handle{owner:self.owner.clone(),id})
    }
    fn check(&self,h:&Handle)->Result<u64,Error>{
        if !Arc::ptr_eq(&self.owner,&h.owner){return Err(Error::Foreign)}
        if !self.entries.contains_key(&h.id){return Err(Error::Missing)}
        Ok(h.id)
    }
    fn entry(&self,h:&Handle)->Result<&Entry,Error>{let id=self.check(h)?;Ok(&self.entries[&id])}
    fn entry_mut(&mut self,h:&Handle)->Result<&mut Entry,Error>{let id=self.check(h)?;self.entries.get_mut(&id).ok_or(Error::Missing)}
    fn describe(id:u64,e:&Entry)->Summary{
        Summary{id,reserved_bytes:e.reserved,state:e.monitor.state(),cancellation_requested:e.cancel.is_cancelled()}
    }
    pub fn summary(&self,h:&Handle)->Result<Summary,Error>{Ok(Self::describe(h.id,self.entry(h)?))}
    pub fn list(&self)->Vec<Summary>{self.entries.iter().map(|(&id,e)|Self::describe(id,e)).collect()}
    pub fn step(&mut self,h:&Handle)->Result<fixture::Snapshot,Error>{self.entry_mut(h)?.monitor.step().map_err(Error::Step)}
    /// Cooperative bounded scheduling. Caller selects the session explicitly;
    /// no background activity or implicit scheduling across sessions.
    pub fn advance(&mut self,h:&Handle,quantum:usize)->Result<fixture::Snapshot,Error>{
        if quantum==0||quantum>MAX_QUANTUM{return Err(Error::Quantum)}
        let e=self.entry_mut(h)?;
        for _ in 0..quantum{
            let s=e.monitor.step().map_err(Error::Step)?;
            if matches!(s.status,fixture::Status::Exited(_)){return Ok(s)}
        }
        Ok(e.monitor.state())
    }
    pub fn request_cancel(&mut self,h:&Handle)->Result<Summary,Error>{
        let e=self.entry_mut(h)?;
        if matches!(e.monitor.state().status,fixture::Status::Exited(_)|fixture::Status::Failed(_)){return Err(Error::Terminal)}
        e.cancel.cancel();Ok(Self::describe(h.id,e))
    }
    pub fn output(&self,h:&Handle)->Result<&[u8],Error>{Ok(self.entry(h)?.monitor.output())}
    pub fn page(&self,h:&Handle,cursor:u64,limit:usize)->Result<events::Page,Error>{self.entry(h)?.monitor.page(cursor,limit).map_err(Error::Monitor)}
    pub fn capture(&mut self,h:&Handle,offset:usize,length:usize)->Result<memory::Capture,Error>{
        self.entry_mut(h)?.monitor.capture(offset,length).map_err(Error::Memory)
    }
    pub fn compare(&self,h:&Handle,a:&memory::Capture,b:&memory::Capture)->Result<memory::Difference,Error>{
        self.entry(h)?.monitor.compare(a,b).map_err(Error::Memory)
    }
    /// Release reservation and invalidate all copies of this handle. Exported
    /// snapshots remain caller-owned; IDs are never reused in this manager.
    pub fn close(&mut self,h:&Handle)->Result<Summary,Error>{
        let id=self.check(h)?;
        let reserved=self.entries[&id].reserved;
        let remaining=self.reserved.checked_sub(reserved).ok_or(Error::Overflow)?;
        let e=self.entries.remove(&id).ok_or(Error::Missing)?;
        let final_state=Self::describe(id,&e);self.reserved=remaining;Ok(final_state)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use fixture::{Instruction::*,Status};
    fn limits()->SessionLimits{SessionLimits{machine:fixture::Limits{memory:32,output:8,steps:4096},capture_bytes:64,events:8}}
    fn manager()->Manager{Manager::new(Limits{sessions:4,reserved_bytes:MAX_RESERVED}).unwrap()}
    #[test]fn independent_sessions_observe_own_memory_and_output(){
        let mut m=manager();
        let a=m.open(&[Set{reg:0,value:65},Store{reg:0,offset:0},Emit{reg:0},Halt{code:0}],limits()).unwrap();
        let b=m.open(&[Load{reg:0,offset:0},Emit{reg:0},Halt{code:0}],limits()).unwrap();
        m.advance(&a,2).unwrap();m.advance(&b,3).unwrap();
        assert_eq!(m.output(&b).unwrap(),&[0]);assert!(m.output(&a).unwrap().is_empty());
        assert_eq!(m.capture(&a,0,4).unwrap().bytes(),&[65,0,0,0]);assert_eq!(m.capture(&b,0,4).unwrap().bytes(),&[0,0,0,0]);
        assert_eq!(m.advance(&a,2).unwrap().status,Status::Exited(0));assert_eq!(m.output(&a).unwrap(),b"A");
    }
    #[test]fn stale_and_foreign_handles_never_alias(){
        let mut a=manager();let mut b=manager();
        let x=a.open(&[Halt{code:0}],limits()).unwrap();let y=b.open(&[Halt{code:0}],limits()).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.summary(&y),Err(Error::Foreign));
        a.close(&x).unwrap();let z=a.open(&[Halt{code:0}],limits()).unwrap();
        assert_ne!(x.id(),z.id());assert_eq!(a.summary(&x),Err(Error::Missing));
    }
    #[test]fn aggregate_reservation_and_count_reclaimed_on_close(){
        let code=[Halt{code:0}];let l=limits();let bytes=Manager::reservation(&code,l).unwrap();
        let mut m=Manager::new(Limits{sessions:2,reserved_bytes:bytes}).unwrap();
        let h=m.open(&code,l).unwrap();let before=m.usage();
        assert!(matches!(m.open(&code,l),Err(Error::Budget)));assert_eq!(m.usage(),before);
        m.close(&h).unwrap();assert_eq!(m.usage(),Usage{sessions:0,reserved_bytes:0});
        assert_eq!(m.open(&code,l).unwrap().id(),2);
        let mut m=Manager::new(Limits{sessions:1,reserved_bytes:MAX_RESERVED}).unwrap();
        m.open(&code,l).unwrap();assert!(matches!(m.open(&code,l),Err(Error::Budget)));
    }
    #[test]fn rejected_open_leaves_id_and_usage_unchanged(){
        let mut m=manager();assert!(matches!(m.open(&[Jump{target:2}],limits()),Err(Error::Machine(fixture::Error::Target))));
        assert_eq!(m.usage(),Usage{sessions:0,reserved_bytes:0});
        assert_eq!(m.open(&[Halt{code:0}],limits()).unwrap().id(),1);
    }
    #[test]fn bounded_quantum_and_cancel_isolation(){
        let mut m=manager();let a=m.open(&[Jump{target:0}],limits()).unwrap();let b=m.open(&[Jump{target:0}],limits()).unwrap();
        assert_eq!(m.advance(&a,0),Err(Error::Quantum));assert_eq!(m.advance(&a,MAX_QUANTUM+1),Err(Error::Quantum));
        assert_eq!(m.advance(&a,MAX_QUANTUM).unwrap().steps,MAX_QUANTUM as u64);
        let q=m.request_cancel(&a).unwrap();assert!(q.cancellation_requested);assert_eq!(q.state.status,Status::Running);
        assert_eq!(m.step(&a),Err(Error::Step(events::StepError::Machine(fixture::Error::Cancelled))));
        assert_eq!(m.step(&b).unwrap().steps,1);assert!(!m.summary(&b).unwrap().cancellation_requested);
    }
    #[test]fn event_pages_and_captures_are_session_scoped(){
        let mut m=manager();let a=m.open(&[Halt{code:0}],limits()).unwrap();let b=m.open(&[Halt{code:0}],limits()).unwrap();
        let x=m.capture(&a,0,4).unwrap();let y=m.capture(&b,0,4).unwrap();
        assert!(matches!(m.compare(&a,&x,&y),Err(Error::Memory(memory::Error::Identity))));
        m.step(&a).unwrap();assert_eq!(m.page(&a,1,1).unwrap().events.len(),1);assert!(m.page(&b,1,1).unwrap().events.is_empty());
        assert_eq!(m.request_cancel(&a),Err(Error::Terminal));
    }
    #[test]fn close_running_fixture_drops_local_state_not_external_receipt(){
        let mut m=manager();let a=m.open(&[Jump{target:0}],limits()).unwrap();m.step(&a).unwrap();
        let last=m.close(&a).unwrap();assert_eq!(last.state.status,Status::Running);
        assert_eq!(m.step(&a),Err(Error::Missing));assert!(m.list().is_empty());
    }
    #[test]fn invalid_limits_and_deterministic_list(){
        assert!(matches!(Manager::new(Limits{sessions:0,reserved_bytes:1}),Err(Error::Limits)));
        let mut m=manager();assert!(matches!(m.open(&[Halt{code:0}],SessionLimits{events:0,..limits()}),Err(Error::Limits)));
        let a=m.open(&[Halt{code:0}],limits()).unwrap();let b=m.open(&[Halt{code:0}],limits()).unwrap();
        assert_eq!(m.list().iter().map(|s|s.id).collect::<Vec<_>>(),vec![a.id(),b.id()]);
    }
}
