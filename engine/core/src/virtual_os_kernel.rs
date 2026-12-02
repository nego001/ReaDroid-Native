//! 124A: deterministic guest-only kernel model.
//! No host OS calls, process creation, filesystem or trusted wall clock.
//! Reservations account for declared logical guest capacity, not actual RAM.
use crate::instruction_route::Architecture;
use std::{collections::BTreeMap,sync::Arc};
pub const MAX_RESERVATIONS:usize=256;
pub const MAX_MEMORY:u64=64*1024*1024;
pub const MAX_FILE_BYTES:u64=32*1024*1024;
pub const MAX_PROCESSES:u32=32;
pub const MAX_THREADS:u32=128;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Guest{WindowsModel,LinuxModel,AndroidModel}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Profile{pub guest:Guest,pub architecture:Architecture}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Default)]
pub struct Resources{pub processes:u32,pub threads:u32,pub memory_bytes:u64,pub file_bytes:u64}
impl Resources{
    fn checked_add(self,b:Self)->Option<Self>{
        Some(Self{processes:self.processes.checked_add(b.processes)?,threads:self.threads.checked_add(b.threads)?,
            memory_bytes:self.memory_bytes.checked_add(b.memory_bytes)?,file_bytes:self.file_bytes.checked_add(b.file_bytes)?})
    }
    fn checked_sub(self,b:Self)->Option<Self>{
        Some(Self{processes:self.processes.checked_sub(b.processes)?,threads:self.threads.checked_sub(b.threads)?,
            memory_bytes:self.memory_bytes.checked_sub(b.memory_bytes)?,file_bytes:self.file_bytes.checked_sub(b.file_bytes)?})
    }
    fn fits(self,b:Self)->bool{
        self.processes<=b.processes&&self.threads<=b.threads&&self.memory_bytes<=b.memory_bytes&&self.file_bytes<=b.file_bytes
    }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub reservations:usize,pub resources:Resources}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Phase{Running,Draining,Stopped}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Phase,Empty,Capacity,Budget,Overflow,Foreign,Missing,Outstanding}
#[derive(Debug,Clone)]
pub struct Reservation{owner:Arc<()>,id:u64}
impl Reservation{pub fn id(&self)->u64{self.id}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Status{pub profile:Profile,pub phase:Phase,pub tick:u64,pub reserved:Resources,pub reservations:usize}
pub struct Kernel{
    owner:Arc<()>,profile:Profile,phase:Phase,tick:u64,limits:Limits,
    reserved:Resources,next_id:u64,records:BTreeMap<u64,Resources>,
}
impl Kernel{
    /// Profile is a label for a future guest ABI model, not a capability
    /// declaration. Opening does not boot a guest or inspect the host.
    pub fn open(profile:Profile,limits:Limits)->Result<Self,Error>{
        let max=Resources{processes:MAX_PROCESSES,threads:MAX_THREADS,memory_bytes:MAX_MEMORY,file_bytes:MAX_FILE_BYTES};
        if limits.reservations==0||limits.reservations>MAX_RESERVATIONS||
            limits.resources==Resources::default()||!limits.resources.fits(max){return Err(Error::Limits)}
        Ok(Self{owner:Arc::new(()),profile,phase:Phase::Running,tick:0,limits,
            reserved:Resources::default(),next_id:1,records:BTreeMap::new()})
    }
    pub fn status(&self)->Status{
        Status{profile:self.profile,phase:self.phase,tick:self.tick,reserved:self.reserved,reservations:self.records.len()}
    }
    pub fn limits(&self)->Limits{self.limits}
    /// Logical time progresses only through explicit requests.
    pub fn advance(&mut self,ticks:u64)->Result<u64,Error>{
        if self.phase==Phase::Stopped{return Err(Error::Phase)}
        if ticks==0{return Err(Error::Empty)}
        let next=self.tick.checked_add(ticks).ok_or(Error::Overflow)?;
        self.tick=next;Ok(next)
    }
    pub fn reserve(&mut self,request:Resources)->Result<Reservation,Error>{
        if self.phase!=Phase::Running{return Err(Error::Phase)}
        if request==Resources::default(){return Err(Error::Empty)}
        if self.records.len()>=self.limits.reservations{return Err(Error::Capacity)}
        if !request.fits(self.limits.resources){return Err(Error::Budget)}
        let total=self.reserved.checked_add(request).ok_or(Error::Overflow)?;
        if !total.fits(self.limits.resources){return Err(Error::Budget)}
        let id=self.next_id;let next=id.checked_add(1).ok_or(Error::Overflow)?;
        self.records.insert(id,request);self.reserved=total;self.next_id=next;
        Ok(Reservation{owner:self.owner.clone(),id})
    }
    pub fn inspect(&self,r:&Reservation)->Result<Resources,Error>{
        if !Arc::ptr_eq(&r.owner,&self.owner){return Err(Error::Foreign)}
        self.records.get(&r.id).copied().ok_or(Error::Missing)
    }
    pub fn release(&mut self,r:&Reservation)->Result<(),Error>{
        let request=self.inspect(r)?;
        let total=self.reserved.checked_sub(request).ok_or(Error::Overflow)?;
        self.records.remove(&r.id);self.reserved=total;Ok(())
    }
    /// Draining closes admission but preserves inspection and cleanup.
    pub fn begin_shutdown(&mut self)->Result<(),Error>{
        if self.phase!=Phase::Running{return Err(Error::Phase)}
        self.phase=Phase::Draining;Ok(())
    }
    pub fn finish_shutdown(&mut self)->Result<(),Error>{
        if self.phase!=Phase::Draining{return Err(Error::Phase)}
        if !self.records.is_empty()||self.reserved!=Resources::default(){return Err(Error::Outstanding)}
        self.phase=Phase::Stopped;Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn profile()->Profile{Profile{guest:Guest::LinuxModel,architecture:Architecture::X64}}
    fn limits()->Limits{Limits{reservations:4,resources:Resources{processes:2,threads:4,memory_bytes:1024,file_bytes:512}}}
    fn kernel()->Kernel{Kernel::open(profile(),limits()).unwrap()}
    fn process()->Resources{Resources{processes:1,threads:1,memory_bytes:512,file_bytes:0}}
    #[test]fn deterministic_initial_state_and_explicit_clock(){
        let mut k=kernel();assert_eq!(k.status(),Status{profile:profile(),phase:Phase::Running,tick:0,reserved:Resources::default(),reservations:0});
        assert_eq!(k.advance(5),Ok(5));assert_eq!(k.advance(7),Ok(12));
        assert_eq!(k.advance(0),Err(Error::Empty));assert_eq!(k.status().tick,12);
    }
    #[test]fn reservations_are_aggregate_and_atomic(){
        let mut k=kernel();let a=k.reserve(process()).unwrap();let b=k.reserve(process()).unwrap();
        let before=k.status();assert!(matches!(k.reserve(process()),Err(Error::Budget)));
        assert_eq!(k.status(),before);assert_eq!(k.inspect(&a),Ok(process()));
        k.release(&a).unwrap();let c=k.reserve(process()).unwrap();
        assert_eq!((a.id(),b.id(),c.id()),(1,2,3));assert_eq!(k.inspect(&a),Err(Error::Missing));
    }
    #[test]fn all_resource_dimensions_have_independent_caps(){
        let mut k=kernel();
        for req in [Resources{processes:3,..Resources::default()},Resources{threads:5,..Resources::default()},
            Resources{memory_bytes:1025,..Resources::default()},Resources{file_bytes:513,..Resources::default()}]{
            assert!(matches!(k.reserve(req),Err(Error::Budget)));
        }
        assert_eq!(k.status().reservations,0);
        let r=k.reserve(Resources{file_bytes:512,..Resources::default()}).unwrap();
        assert!(matches!(k.reserve(Resources{file_bytes:1,..Resources::default()}),Err(Error::Budget)));
        k.release(&r).unwrap();assert_eq!(k.status().reserved,Resources::default());
    }
    #[test]fn reservations_are_instance_scoped(){
        let mut a=kernel();let mut b=kernel();let x=a.reserve(process()).unwrap();let y=b.reserve(process()).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.inspect(&y),Err(Error::Foreign));
        assert_eq!(a.release(&y),Err(Error::Foreign));assert_eq!(a.inspect(&x),Ok(process()));
        let clone=x.clone();a.release(&x).unwrap();assert_eq!(a.release(&clone),Err(Error::Missing));
        assert_eq!(b.inspect(&y),Ok(process()));
    }
    #[test]fn reservation_count_and_empty_request(){
        let mut k=kernel();assert!(matches!(k.reserve(Resources::default()),Err(Error::Empty)));
        let r=k.reserve(Resources{file_bytes:1,..Resources::default()}).unwrap();
        for _ in 0..3{k.reserve(Resources{file_bytes:1,..Resources::default()}).unwrap();}
        assert!(matches!(k.reserve(Resources{file_bytes:1,..Resources::default()}),Err(Error::Capacity)));
        k.release(&r).unwrap();assert_eq!(k.reserve(Resources{file_bytes:1,..Resources::default()}).unwrap().id(),5);
    }
    #[test]fn draining_blocks_admission_and_requires_cleanup(){
        let mut k=kernel();let r=k.reserve(process()).unwrap();
        assert_eq!(k.finish_shutdown(),Err(Error::Phase));k.begin_shutdown().unwrap();
        assert!(matches!(k.reserve(process()),Err(Error::Phase)));assert_eq!(k.finish_shutdown(),Err(Error::Outstanding));
        assert_eq!(k.inspect(&r),Ok(process()));assert_eq!(k.advance(1),Ok(1));k.release(&r).unwrap();
        k.finish_shutdown().unwrap();assert_eq!(k.status().phase,Phase::Stopped);
        assert_eq!(k.advance(1),Err(Error::Phase));assert_eq!(k.begin_shutdown(),Err(Error::Phase));
    }
    #[test]fn overflow_does_not_mutate_clock_or_admission(){
        let mut k=kernel();assert_eq!(k.advance(u64::MAX),Ok(u64::MAX));
        assert_eq!(k.advance(1),Err(Error::Overflow));assert_eq!(k.status().tick,u64::MAX);
        k.next_id=u64::MAX;let before=k.status();
        assert!(matches!(k.reserve(process()),Err(Error::Overflow)));assert_eq!(k.status(),before);
    }
    #[test]fn invalid_limits_rejected_without_opening(){
        for l in [Limits{reservations:0,..limits()},Limits{reservations:MAX_RESERVATIONS+1,..limits()},
            Limits{resources:Resources::default(),..limits()},Limits{resources:Resources{memory_bytes:MAX_MEMORY+1,..Resources::default()},..limits()}]{
            assert!(matches!(Kernel::open(profile(),l),Err(Error::Limits)));
        }
    }
    #[test]fn guest_profiles_are_explicit_labels(){
        for (guest,architecture) in [(Guest::WindowsModel,Architecture::X86),(Guest::LinuxModel,Architecture::A32),(Guest::AndroidModel,Architecture::A64)]{
            let p=Profile{guest,architecture};let k=Kernel::open(p,limits()).unwrap();assert_eq!(k.status().profile,p);
        }
    }
}
