//! 122H: local policy broker for the owned fixture-machine laboratory.
//! No native process, OS sandbox, authenticated identity or trusted clock.
//! The embedding caller is the policy administrator; a private handle
//! scopes access inside this broker, not across a hostile process boundary.
//! Logical time is caller supplied and monotonically nondecreasing.
use crate::{runtime_session_manager as sessions,runtime_fixture_machine as fixture,
    runtime_memory_inspector as memory,runtime_event_monitor as events};
use std::{collections::BTreeMap,sync::Arc};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Permissions{pub execute:bool,pub observe:bool,pub cancel:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Grant{pub permissions:Permissions,pub expires_at:u64}
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,inner:sessions::Handle}
impl Handle{pub fn id(&self)->u64{self.inner.id()}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Operation{Execute,Observe,Cancel}
/// Execution permission exposes only progress and outcome, never registers or PC.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ExecutionReceipt{pub steps:u64,pub status:fixture::Status}
impl From<fixture::Snapshot> for ExecutionReceipt{
    fn from(s:fixture::Snapshot)->Self{Self{steps:s.steps,status:s.status}}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Foreign,Missing,Time,Expired,Denied(Operation),Session(sessions::Error)}
struct Record{handle:sessions::Handle,grant:Grant}
pub struct Guardian{
    owner:Arc<()>,manager:sessions::Manager,records:BTreeMap<u64,Record>,now:u64,
}
impl Guardian{
    pub fn new(limits:sessions::Limits,now:u64)->Result<Self,Error>{
        Ok(Self{owner:Arc::new(()),manager:sessions::Manager::new(limits).map_err(Error::Session)?,records:BTreeMap::new(),now})
    }
    fn clock(&mut self,now:u64)->Result<(),Error>{
        if now<self.now{return Err(Error::Time)}
        self.now=now;Ok(())
    }
    fn lookup(&self,h:&Handle)->Result<&Record,Error>{
        if !Arc::ptr_eq(&self.owner,&h.owner){return Err(Error::Foreign)}
        self.records.get(&h.id()).ok_or(Error::Missing)
    }
    fn authorize(&mut self,h:&Handle,now:u64,op:Operation)->Result<sessions::Handle,Error>{
        self.clock(now)?;
        let r=self.lookup(h)?;
        if now>=r.grant.expires_at{return Err(Error::Expired)}
        let p=r.grant.permissions;
        if !match op{Operation::Execute=>p.execute,Operation::Observe=>p.observe,Operation::Cancel=>p.cancel}{
            return Err(Error::Denied(op))
        }
        Ok(r.handle.clone())
    }
    /// Only an embedding administrator can create a session via &mut self.
    /// All grant fields are declarations from that caller.
    pub fn open(&mut self,now:u64,code:&[fixture::Instruction],limits:sessions::SessionLimits,grant:Grant)->Result<Handle,Error>{
        self.clock(now)?;
        if now>=grant.expires_at{return Err(Error::Expired)}
        if !grant.permissions.execute{return Err(Error::Denied(Operation::Execute))}
        let inner=self.manager.open(code,limits).map_err(Error::Session)?;
        let id=inner.id();
        self.records.insert(id,Record{handle:inner.clone(),grant});
        Ok(Handle{owner:self.owner.clone(),inner})
    }
    pub fn usage(&self)->sessions::Usage{self.manager.usage()}
    pub fn step(&mut self,h:&Handle,now:u64)->Result<ExecutionReceipt,Error>{
        let k=self.authorize(h,now,Operation::Execute)?;
        self.manager.step(&k).map(ExecutionReceipt::from).map_err(Error::Session)
    }
    pub fn advance(&mut self,h:&Handle,now:u64,quantum:usize)->Result<ExecutionReceipt,Error>{
        let k=self.authorize(h,now,Operation::Execute)?;
        self.manager.advance(&k,quantum).map(ExecutionReceipt::from).map_err(Error::Session)
    }
    pub fn summary(&mut self,h:&Handle,now:u64)->Result<sessions::Summary,Error>{
        let k=self.authorize(h,now,Operation::Observe)?;
        self.manager.summary(&k).map_err(Error::Session)
    }
    pub fn output(&mut self,h:&Handle,now:u64)->Result<&[u8],Error>{
        let k=self.authorize(h,now,Operation::Observe)?;
        self.manager.output(&k).map_err(Error::Session)
    }
    pub fn page(&mut self,h:&Handle,now:u64,cursor:u64,limit:usize)->Result<events::Page,Error>{
        let k=self.authorize(h,now,Operation::Observe)?;
        self.manager.page(&k,cursor,limit).map_err(Error::Session)
    }
    pub fn capture(&mut self,h:&Handle,now:u64,offset:usize,length:usize)->Result<memory::Capture,Error>{
        let k=self.authorize(h,now,Operation::Observe)?;
        self.manager.capture(&k,offset,length).map_err(Error::Session)
    }
    pub fn compare(&mut self,h:&Handle,now:u64,a:&memory::Capture,b:&memory::Capture)->Result<memory::Difference,Error>{
        let k=self.authorize(h,now,Operation::Observe)?;
        self.manager.compare(&k,a,b).map_err(Error::Session)
    }
    pub fn cancel(&mut self,h:&Handle,now:u64)->Result<(),Error>{
        let k=self.authorize(h,now,Operation::Cancel)?;
        self.manager.request_cancel(&k).map_err(Error::Session)?;Ok(())
    }
    fn drop_record(&mut self,id:u64)->Result<(),Error>{
        let r=self.records.get(&id).ok_or(Error::Missing)?;
        self.manager.close(&r.handle).map_err(Error::Session)?;
        self.records.remove(&id);Ok(())
    }
    /// Administrative revocation closes the synchronous local machine.
    /// It does not expose the last snapshot or erase previously exported data.
    pub fn revoke(&mut self,h:&Handle,now:u64)->Result<(),Error>{
        self.clock(now)?;self.lookup(h)?;self.drop_record(h.id())
    }
    /// Explicit cleanup; expiry blocks operations even before this is called.
    pub fn reap_expired(&mut self,now:u64)->Result<usize,Error>{
        self.clock(now)?;
        let ids=self.records.iter().filter_map(|(&id,r)|(now>=r.grant.expires_at).then_some(id)).collect::<Vec<_>>();
        for &id in &ids{self.drop_record(id)?;}
        Ok(ids.len())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use fixture::{Instruction::*,Status};
    fn guard()->Guardian{Guardian::new(sessions::Limits{sessions:4,reserved_bytes:65536},10).unwrap()}
    fn limits()->sessions::SessionLimits{sessions::SessionLimits{machine:fixture::Limits{memory:32,output:8,steps:16},capture_bytes:64,events:8}}
    fn grant()->Grant{Grant{permissions:Permissions{execute:true,observe:true,cancel:true},expires_at:20}}
    #[test]fn permitted_fixture_execution_and_observation(){
        let mut g=guard();let h=g.open(10,&[Set{reg:0,value:65},Emit{reg:0},Halt{code:0}],limits(),grant()).unwrap();
        assert_eq!(g.advance(&h,11,3).unwrap().status,Status::Exited(0));
        assert_eq!(g.output(&h,11).unwrap(),b"A");assert_eq!(g.page(&h,11,1,8).unwrap().events.len(),3);
    }
    #[test]fn denied_observation_and_cancel_do_not_advance_machine(){
        let mut g=guard();let h=g.open(10,&[Jump{target:0}],limits(),Grant{permissions:Permissions{execute:true,observe:false,cancel:false},..grant()}).unwrap();
        assert_eq!(g.summary(&h,11),Err(Error::Denied(Operation::Observe)));
        assert!(matches!(g.output(&h,11),Err(Error::Denied(Operation::Observe))));
        assert!(matches!(g.capture(&h,11,0,4),Err(Error::Denied(Operation::Observe))));
        assert_eq!(g.cancel(&h,11),Err(Error::Denied(Operation::Cancel)));
        assert_eq!(g.step(&h,11).unwrap().steps,1);
    }
    #[test]fn execute_only_returns_progress_not_register_snapshot(){
        let mut g=guard();
        let h=g.open(10,&[Set{reg:0,value:0xdeadbeef},Halt{code:0}],limits(),Grant{permissions:Permissions{execute:true,observe:false,cancel:false},..grant()}).unwrap();
        let ExecutionReceipt{steps,status}=g.step(&h,11).unwrap();
        assert_eq!(steps,1);assert_eq!(status,Status::Running);
        assert_eq!(g.summary(&h,11),Err(Error::Denied(Operation::Observe)));
        assert!(matches!(g.page(&h,11,1,8),Err(Error::Denied(Operation::Observe))));
        assert_eq!(g.advance(&h,11,1).unwrap(),ExecutionReceipt{steps:2,status:Status::Exited(0)});
    }
    #[test]fn expired_grant_blocks_all_operations_and_releases_resources(){
        let mut g=guard();let h=g.open(10,&[Jump{target:0}],limits(),grant()).unwrap();
        g.step(&h,19).unwrap();assert_eq!(g.step(&h,20),Err(Error::Expired));
        assert_eq!(g.summary(&h,20),Err(Error::Expired));assert_eq!(g.cancel(&h,20),Err(Error::Expired));
        assert_eq!(g.usage().sessions,1);assert_eq!(g.reap_expired(20),Ok(1));
        assert_eq!(g.usage().reserved_bytes,0);assert_eq!(g.step(&h,20),Err(Error::Missing));
    }
    #[test]fn revoke_invalidates_clones_without_affecting_other_session(){
        let mut g=guard();let a=g.open(10,&[Jump{target:0}],limits(),grant()).unwrap();let copy=a.clone();
        let b=g.open(10,&[Halt{code:0}],limits(),grant()).unwrap();
        g.revoke(&a,11).unwrap();assert_eq!(g.step(&copy,11),Err(Error::Missing));
        assert_eq!(g.step(&b,11).unwrap().status,Status::Exited(0));
        let c=g.open(11,&[Halt{code:0}],limits(),grant()).unwrap();assert_ne!(a.id(),c.id());
    }
    #[test]fn foreign_handle_with_same_id_rejected(){
        let mut a=guard();let mut b=guard();let x=a.open(10,&[Halt{code:0}],limits(),grant()).unwrap();
        let y=b.open(10,&[Halt{code:0}],limits(),grant()).unwrap();assert_eq!(x.id(),y.id());
        assert_eq!(a.step(&y,10),Err(Error::Foreign));assert_eq!(a.revoke(&y,10),Err(Error::Foreign));
        assert_eq!(a.summary(&x,10).unwrap().state.steps,0);
    }
    #[test]fn rollback_of_logical_clock_rejected(){
        let mut g=guard();let h=g.open(10,&[Jump{target:0}],limits(),grant()).unwrap();
        g.step(&h,15).unwrap();assert_eq!(g.step(&h,14),Err(Error::Time));
        assert_eq!(g.summary(&h,15).unwrap().state.steps,1);
    }
    #[test]fn cancelled_session_has_actual_failure_on_next_step(){
        let mut g=guard();let h=g.open(10,&[Jump{target:0}],limits(),grant()).unwrap();
        g.cancel(&h,11).unwrap();assert_eq!(g.summary(&h,11).unwrap().state.status,Status::Ready);
        assert_eq!(g.step(&h,11),Err(Error::Session(sessions::Error::Step(events::StepError::Machine(fixture::Error::Cancelled)))));
        assert_eq!(g.page(&h,11,1,8).unwrap().events[0].outcome,events::Outcome::Failed(fixture::Error::Cancelled));
    }
    #[test]fn invalid_grants_do_not_allocate_and_reap_is_selective(){
        let mut g=guard();let code=[Halt{code:0}];
        assert!(matches!(g.open(10,&code,limits(),Grant{expires_at:10,..grant()}),Err(Error::Expired)));
        assert!(matches!(g.open(10,&code,limits(),Grant{permissions:Permissions{execute:false,observe:true,cancel:true},..grant()}),Err(Error::Denied(Operation::Execute))));
        assert_eq!(g.usage().sessions,0);
        let a=g.open(10,&code,limits(),grant()).unwrap();let b=g.open(10,&code,limits(),Grant{expires_at:30,..grant()}).unwrap();
        assert_eq!(a.id(),1);assert_eq!(g.reap_expired(20),Ok(1));assert_eq!(g.reap_expired(20),Ok(0));
        assert_eq!(g.step(&b,20).unwrap().status,Status::Exited(0));
    }
}
