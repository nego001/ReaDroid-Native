//! 124E: typed guest service broker, not an architectural syscall ABI.
//! The embedding caller is the trusted administrator. Guests receive only
//! scoped local grants and typed requests. No host paths or syscall forwarding.
use crate::{virtual_os_thread as sched,virtual_os_process as process,virtual_os_kernel as kernel,virtual_os_vfs as vfs};
use std::{collections::BTreeMap,sync::Arc};
pub const MAX_GRANTS:usize=128;
pub const MAX_TRANSFER:usize=64*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq,Default)]
pub struct Permissions{pub clock:bool,pub read:bool,pub write:bool,pub list:bool,pub remove:bool,pub exit:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Operation{Clock,Read,Write,List,Remove,Exit}
#[derive(Debug,Clone,Copy)]
pub enum Request<'a>{Clock,Read{path:&'a str,offset:usize,length:usize},Create{path:&'a str,bytes:&'a [u8]},Replace{path:&'a str,bytes:&'a [u8]},Mkdir{path:&'a str},List{path:&'a str},Remove{path:&'a str},ExitSelf(i32),Unsupported(u64)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Response{Tick(u64),Bytes(Vec<u8>),Entries(Vec<vfs::Entry>),Done}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Capacity,Foreign,Missing,Expired,Phase,ProcessState,Scope,Grant,Transfer,Overflow,Unsupported,Denied(Operation),Service(sched::Error)}
#[derive(Debug,Clone)]
pub struct Handle{owner:Arc<()>,id:u64}
impl Handle{pub fn id(&self)->u64{self.id}}
struct Grant{process:process::Handle,permissions:Permissions,root:String,expires:u64}
pub struct Broker{owner:Arc<()>,scheduler:sched::Scheduler,next_id:u64,grants:BTreeMap<u64,Grant>}
fn allowed(p:Permissions,op:Operation)->bool{
    match op{Operation::Clock=>p.clock,Operation::Read=>p.read,Operation::Write=>p.write,Operation::List=>p.list,Operation::Remove=>p.remove,Operation::Exit=>p.exit}
}
fn canonical(path:&str)->bool{
    path=="/"||(path.starts_with('/')&&path.len()<=vfs::MAX_PATH&&
        path[1..].split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."&&s.len()<=vfs::MAX_COMPONENT&&
            s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'))))
}
fn in_scope(root:&str,path:&str,allow_root:bool)->bool{
    canonical(path)&&((allow_root&&path==root)||path.strip_prefix(root).is_some_and(|tail|tail.starts_with('/')))
}
impl Broker{
    pub fn open(scheduler:sched::Scheduler)->Self{
        Self{owner:Arc::new(()),scheduler,next_id:1,grants:BTreeMap::new()}
    }
    pub fn status(&self)->kernel::Status{self.scheduler.status()}
    pub fn grant_count(&self)->usize{self.grants.len()}
    /// Root is an existing non-root guest directory. Grants may overlap
    /// intentionally; they are capabilities over a shared volume, not
    /// private per-process filesystems. Expiration uses logical ticks.
    pub fn grant(&mut self,p:&process::Handle,permissions:Permissions,root:&str,expires:u64)->Result<Handle,Error>{
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        if permissions==Permissions::default()||expires<=self.status().tick{return Err(Error::Grant)}
        let state=self.scheduler.inspect_process(p).map_err(Error::Service)?.state;
        if matches!(state,process::State::Exited(_)){return Err(Error::ProcessState)}
        if root=="/"||!canonical(root){return Err(Error::Scope)}
        self.scheduler.list_directory(root).map_err(Error::Service)?;
        if self.grants.len()>=MAX_GRANTS{return Err(Error::Capacity)}
        let id=self.next_id;let next=id.checked_add(1).ok_or(Error::Overflow)?;
        self.grants.insert(id,Grant{process:p.clone(),permissions,root:root.into(),expires});self.next_id=next;
        Ok(Handle{owner:self.owner.clone(),id})
    }
    fn record(&self,h:&Handle)->Result<&Grant,Error>{
        if !Arc::ptr_eq(&h.owner,&self.owner){return Err(Error::Foreign)}
        self.grants.get(&h.id).ok_or(Error::Missing)
    }
    pub fn revoke(&mut self,h:&Handle)->Result<(),Error>{self.record(h)?;self.grants.remove(&h.id);Ok(())}
    pub fn reap_expired(&mut self)->usize{
        let now=self.status().tick;let before=self.grants.len();
        self.grants.retain(|_,g|g.expires>now);before-self.grants.len()
    }
    /// Administrator dispatch advances logical time, not guest instruction execution.
    pub fn dispatch(&mut self,ticks:u64)->Result<Option<sched::Dispatch>,Error>{self.scheduler.dispatch(ticks).map_err(Error::Service)}
    pub fn suspend_process(&mut self,p:&process::Handle)->Result<(),Error>{self.scheduler.suspend_process(p).map_err(Error::Service)}
    pub fn resume_process(&mut self,p:&process::Handle)->Result<(),Error>{self.scheduler.resume_process(p).map_err(Error::Service)}
    pub fn begin_shutdown(&mut self)->Result<(),Error>{self.scheduler.begin_shutdown().map_err(Error::Service)}
    /// Return scheduler to trusted administration, invalidating this broker's
    /// grant identity. Not a guest service or privilege escalation route.
    pub fn into_scheduler(self)->sched::Scheduler{self.scheduler}
    pub fn call(&mut self,h:&Handle,request:Request<'_>)->Result<Response,Error>{
        let g=self.record(h)?;
        if self.status().phase!=kernel::Phase::Running{return Err(Error::Phase)}
        if self.status().tick>=g.expires{return Err(Error::Expired)}
        if self.scheduler.inspect_process(&g.process).map_err(Error::Service)?.state!=process::State::Running{return Err(Error::ProcessState)}
        let (op,path,root_ok)=match request{
            Request::Clock=>(Operation::Clock,None,false),
            Request::Read{path,..}=>(Operation::Read,Some(path),false),
            Request::Create{path,..}|Request::Replace{path,..}|Request::Mkdir{path}=>(Operation::Write,Some(path),false),
            Request::List{path}=>(Operation::List,Some(path),true),
            Request::Remove{path}=>(Operation::Remove,Some(path),false),
            Request::ExitSelf(_)=>(Operation::Exit,None,false),
            Request::Unsupported(_)=>return Err(Error::Unsupported),
        };
        if !allowed(g.permissions,op){return Err(Error::Denied(op))}
        if path.is_some_and(|p|!in_scope(&g.root,p,root_ok)){return Err(Error::Scope)}
        match request{
            Request::Read{length,..} if length>MAX_TRANSFER=>return Err(Error::Transfer),
            Request::Create{bytes,..}|Request::Replace{bytes,..} if bytes.len()>MAX_TRANSFER=>return Err(Error::Transfer),
            _=>{}
        }
        let process=g.process.clone();
        let s=&mut self.scheduler;
        match request{
            Request::Clock=>Ok(Response::Tick(s.status().tick)),
            Request::Read{path,offset,length}=>Ok(Response::Bytes(s.read_file(path,offset,length).map_err(Error::Service)?.to_vec())),
            Request::List{path}=>Ok(Response::Entries(s.list_directory(path).map_err(Error::Service)?)),
            Request::Create{path,bytes}=>{s.create_file(path,bytes).map_err(Error::Service)?;Ok(Response::Done)},
            Request::Replace{path,bytes}=>{s.replace_file(path,bytes).map_err(Error::Service)?;Ok(Response::Done)},
            Request::Mkdir{path}=>{s.mkdir(path).map_err(Error::Service)?;Ok(Response::Done)},
            Request::Remove{path}=>{s.remove_path(path).map_err(Error::Service)?;Ok(Response::Done)},
            Request::ExitSelf(code)=>{s.exit_process(&process,code).map_err(Error::Service)?;Ok(Response::Done)},
            Request::Unsupported(_)=>Err(Error::Unsupported),
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::instruction_route::Architecture;
    fn fixture()->(Broker,process::Handle,process::Handle){
        let mut s=sched::Scheduler::open(kernel::Profile{guest:kernel::Guest::LinuxModel,architecture:Architecture::X64},
            kernel::Limits{reservations:12,resources:kernel::Resources{processes:2,threads:4,memory_bytes:1024,file_bytes:1024}},2,4).unwrap();
        let a=s.create_process("a",128).unwrap();let b=s.create_process("b",128).unwrap();
        s.start_process(&a).unwrap();s.start_process(&b).unwrap();s.create_thread(&a).unwrap();s.create_thread(&b).unwrap();
        s.mount_volume(vfs::Limits{nodes:16,bytes:1024}).unwrap();
        s.mkdir("/a").unwrap();s.mkdir("/ab").unwrap();s.create_file("/ab/secret",&[9]).unwrap();
        (Broker::open(s),a,b)
    }
    fn full()->Permissions{Permissions{clock:true,read:true,write:true,list:true,remove:true,exit:true}}
    #[test]fn typed_file_services_and_clock(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,full(),"/a",100).unwrap();
        assert_eq!(b.call(&h,Request::Clock),Ok(Response::Tick(0)));
        b.call(&h,Request::Mkdir{path:"/a/d"}).unwrap();
        b.call(&h,Request::Create{path:"/a/d/f",bytes:&[1,2]}).unwrap();
        b.call(&h,Request::Replace{path:"/a/d/f",bytes:&[3,4]}).unwrap();
        assert_eq!(b.call(&h,Request::Read{path:"/a/d/f",offset:1,length:1}),Ok(Response::Bytes(vec![4])));
        assert_eq!(b.call(&h,Request::List{path:"/a/d"}),Ok(Response::Entries(vec![vfs::Entry{path:"/a/d/f".into(),kind:vfs::Kind::File,bytes:2}])));
        b.call(&h,Request::Remove{path:"/a/d/f"}).unwrap();
        assert_eq!(b.call(&h,Request::List{path:"/a/d"}),Ok(Response::Entries(vec![])));
    }
    #[test]fn denied_operations_do_not_change_storage(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,Permissions{list:true,..Permissions::default()},"/a",100).unwrap();
        assert_eq!(b.call(&h,Request::Create{path:"/a/f",bytes:&[1]}),Err(Error::Denied(Operation::Write)));
        assert_eq!(b.call(&h,Request::Clock),Err(Error::Denied(Operation::Clock)));
        assert_eq!(b.call(&h,Request::List{path:"/a"}),Ok(Response::Entries(vec![])));
    }
    #[test]fn scope_rejects_siblings_traversal_and_root_modification(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,full(),"/a",100).unwrap();
        for path in ["/ab/secret","/a/../ab/secret","/a//f","/a/./f","/a\\f","/a","/"]{
            assert_eq!(b.call(&h,Request::Read{path,offset:0,length:1}),Err(Error::Scope));
        }
        assert_eq!(b.call(&h,Request::Remove{path:"/a"}),Err(Error::Scope));
        assert_eq!(b.call(&h,Request::List{path:"/a"}),Ok(Response::Entries(vec![])));
    }
    #[test]fn expiry_is_exclusive_and_reap_invalidates_handles(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,full(),"/a",3).unwrap();
        b.dispatch(2).unwrap();assert_eq!(b.call(&h,Request::Clock),Ok(Response::Tick(2)));
        b.dispatch(1).unwrap();assert_eq!(b.call(&h,Request::Clock),Err(Error::Expired));
        assert_eq!(b.reap_expired(),1);assert_eq!(b.call(&h,Request::Clock),Err(Error::Missing));
    }
    #[test]fn suspension_exit_and_other_process_are_distinct(){
        let (mut b,p,q)=fixture();let a=b.grant(&p,full(),"/a",100).unwrap();let c=b.grant(&q,full(),"/ab",100).unwrap();
        b.suspend_process(&p).unwrap();assert_eq!(b.call(&a,Request::Clock),Err(Error::ProcessState));b.resume_process(&p).unwrap();
        b.call(&a,Request::ExitSelf(7)).unwrap();assert_eq!(b.call(&a,Request::Clock),Err(Error::ProcessState));
        assert_eq!(b.call(&c,Request::Read{path:"/ab/secret",offset:0,length:1}),Ok(Response::Bytes(vec![9])));
    }
    #[test]fn revoked_and_foreign_grants_are_invalid(){
        let (mut a,p,_)=fixture();let (mut b,q,_)=fixture();
        let x=a.grant(&p,full(),"/a",100).unwrap();let y=b.grant(&q,full(),"/a",100).unwrap();
        assert_eq!(x.id(),y.id());assert_eq!(a.call(&y,Request::Clock),Err(Error::Foreign));
        a.revoke(&x).unwrap();assert_eq!(a.call(&x,Request::Clock),Err(Error::Missing));
        assert_eq!(a.grant(&p,full(),"/a",100).unwrap().id(),2);
    }
    #[test]fn unknown_requests_transfer_limits_and_draining_fail_closed(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,full(),"/a",100).unwrap();let before=b.status();
        assert_eq!(b.call(&h,Request::Unsupported(123)),Err(Error::Unsupported));
        assert_eq!(b.call(&h,Request::Create{path:"/a/f",bytes:&vec![0;MAX_TRANSFER+1]}),Err(Error::Transfer));
        assert_eq!(b.call(&h,Request::Read{path:"/a/f",offset:0,length:MAX_TRANSFER+1}),Err(Error::Transfer));
        assert_eq!(b.status(),before);b.begin_shutdown().unwrap();assert_eq!(b.call(&h,Request::Clock),Err(Error::Phase));
    }
    #[test]fn invalid_grants_are_atomic_and_capacity_bounded(){
        let (mut b,p,_)=fixture();
        assert!(matches!(b.grant(&p,full(),"/",100),Err(Error::Scope)));
        assert!(matches!(b.grant(&p,full(),"/a",0),Err(Error::Grant)));
        assert!(matches!(b.grant(&p,Permissions::default(),"/a",100),Err(Error::Grant)));
        for id in 1..=MAX_GRANTS{assert_eq!(b.grant(&p,full(),"/a",100).unwrap().id(),id as u64);}
        assert!(matches!(b.grant(&p,full(),"/a",100),Err(Error::Capacity)));
    }
    #[test]fn returning_to_admin_does_not_preserve_old_grant_identity(){
        let (mut b,p,_)=fixture();let h=b.grant(&p,full(),"/a",100).unwrap();
        let mut new=Broker::open(b.into_scheduler());let next=new.grant(&p,full(),"/a",100).unwrap();
        assert_eq!(h.id(),next.id());assert_eq!(new.call(&h,Request::Clock),Err(Error::Foreign));
    }
}
