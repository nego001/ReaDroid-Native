//! 122B experimental capability inventory, without process discovery or launch.
//! Host target is the compiled binary's OS/architecture, not guest availability.
//! Provider declarations remain unverified. No declaration can produce a
//! measured execution or verified isolation result.
use crate::runtime_admission as admission;
use std::collections::{BTreeMap,BTreeSet};
pub const MAX_PROVIDERS:usize=32;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HostOs{Linux,Windows,MacOs,Android,Other}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HostCpu{X86,X64,Arm64,Arm32,Other}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct HostTarget{pub os:HostOs,pub cpu:HostCpu}
pub fn host_target()->HostTarget{
    let os=match std::env::consts::OS{"linux"=>HostOs::Linux,"windows"=>HostOs::Windows,"macos"=>HostOs::MacOs,"android"=>HostOs::Android,_=>HostOs::Other};
    let cpu=match std::env::consts::ARCH{"x86"=>HostCpu::X86,"x86_64"=>HostCpu::X64,"aarch64"=>HostCpu::Arm64,"arm"=>HostCpu::Arm32,_=>HostCpu::Other};
    HostTarget{os,cpu}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,InvalidIdentity,DuplicateProvider,DuplicateTuple,EmptyCapabilities,StaleRevision,MissingProvider}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Availability{Unsupported,Unavailable,PolicyUnsupported,DeclaredCompatible}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Evidence{DeclarationOnly}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Match{pub provider:u64,pub revision:u64,pub availability:Availability,pub evidence:Evidence}
pub struct Inventory{revision:u64,providers:BTreeMap<u64,admission::Provider>}
impl Inventory{
    pub fn open(revision:u64,providers:&[admission::Provider])->Result<Self,Error>{
        if revision==0{return Err(Error::InvalidIdentity)}
        if providers.len()>MAX_PROVIDERS{return Err(Error::Budget)}
        let mut map=BTreeMap::new();
        for p in providers{
            if p.id==0||p.revision==0{return Err(Error::InvalidIdentity)}
            if p.tuples.is_empty(){return Err(Error::EmptyCapabilities)}
            if p.tuples.len()>admission::MAX_CAPABILITIES{return Err(Error::Budget)}
            let mut seen=BTreeSet::new();
            if p.tuples.iter().any(|t|!seen.insert(*t)){return Err(Error::DuplicateTuple)}
            if map.insert(p.id,p.clone()).is_some(){return Err(Error::DuplicateProvider)}
        }
        Ok(Self{revision,providers:map})
    }
    pub fn revision(&self)->u64{self.revision}
    pub fn count(&self)->usize{self.providers.len()}
    /// No automatic provider preference; callers explicitly select an ID.
    pub fn matches(&self,tuple:admission::Tuple)->Vec<Match>{
        self.providers.values().map(|p|{
            let availability=if !p.tuples.contains(&tuple){Availability::Unsupported}
                else if !p.ready{Availability::Unavailable}
                else if !p.isolated||!p.enforces_limits||!p.network_blocked||!p.host_files_blocked||!p.credentials_blocked||!p.privilege_blocked{Availability::PolicyUnsupported}
                else{Availability::DeclaredCompatible};
            Match{provider:p.id,revision:p.revision,availability,evidence:Evidence::DeclarationOnly}
        }).collect()
    }
    pub fn admit(&self,revision:u64,a:&admission::Artifact,t:admission::Target,g:admission::Grant,p:admission::Policy,now:u64)->Result<admission::Verdict,Error>{
        if revision!=self.revision{return Err(Error::StaleRevision)}
        let provider=self.providers.get(&t.provider).ok_or(Error::MissingProvider)?;
        Ok(admission::admit(a,t,g,p,provider,now))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use admission::{Abi,Cpu,Format,Guest,Limits,Provider,Tuple};
    fn tuple()->Tuple{Tuple{guest:Guest::Windows,cpu:Cpu::X64,format:Format::Pe32Plus,abi:Abi::Win64}}
    fn provider(id:u64)->Provider{Provider{id,revision:1,ready:true,isolated:true,enforces_limits:true,
        network_blocked:true,host_files_blocked:true,credentials_blocked:true,privilege_blocked:true,
        maximum:Limits{wall_ms:1000,cpu_ms:500,memory_bytes:65536,output_bytes:4096,io_bytes:4096,processes:1},tuples:vec![tuple()]}}
    #[test]fn host_target_is_compile_target_not_guest(){
        let h=host_target();
        assert_eq!(h.os==HostOs::Windows,cfg!(target_os="windows"));
        assert_eq!(h.cpu==HostCpu::X64,cfg!(target_arch="x86_64"));
    }
    #[test]fn empty_registry_does_not_invent_provider(){
        let i=Inventory::open(1,&[]).unwrap();assert_eq!(i.count(),0);assert!(i.matches(tuple()).is_empty());
    }
    #[test]fn declaration_only_and_stable_order(){
        let i=Inventory::open(7,&[provider(9),provider(2)]).unwrap();
        assert_eq!(i.revision(),7);
        let m=i.matches(tuple());assert_eq!(m.iter().map(|m|m.provider).collect::<Vec<_>>(),vec![2,9]);
        assert!(m.iter().all(|m|m.evidence==Evidence::DeclarationOnly&&m.availability==Availability::DeclaredCompatible));
    }
    #[test]fn distinct_availability_without_fallback(){
        let mut a=provider(1);a.ready=false;let mut b=provider(2);b.network_blocked=false;
        let mut c=provider(3);c.tuples=vec![Tuple{cpu:Cpu::Arm64,..tuple()}];
        let i=Inventory::open(1,&[a,b,c,provider(4)]).unwrap();
        assert_eq!(i.matches(tuple()).iter().map(|m|m.availability).collect::<Vec<_>>(),
            vec![Availability::Unavailable,Availability::PolicyUnsupported,Availability::Unsupported,Availability::DeclaredCompatible]);
    }
    #[test]fn duplicate_provider_and_tuple_rejected(){
        assert!(matches!(Inventory::open(1,&[provider(1),provider(1)]),Err(Error::DuplicateProvider)));
        let mut p=provider(1);p.tuples.push(tuple());assert!(matches!(Inventory::open(1,&[p]),Err(Error::DuplicateTuple)));
    }
    #[test]fn invalid_ids_empty_capabilities_and_budget(){
        assert!(matches!(Inventory::open(0,&[]),Err(Error::InvalidIdentity)));
        assert!(matches!(Inventory::open(1,&[provider(0)]),Err(Error::InvalidIdentity)));
        let mut p=provider(1);p.tuples.clear();assert!(matches!(Inventory::open(1,&[p]),Err(Error::EmptyCapabilities)));
        let many=(1..=MAX_PROVIDERS+1).map(|n|provider(n as u64)).collect::<Vec<_>>();
        assert!(matches!(Inventory::open(1,&many),Err(Error::Budget)));
    }
    #[test]fn owned_snapshot_is_not_mutated_by_caller(){
        let mut p=provider(1);let i=Inventory::open(1,&[p.clone()]).unwrap();p.ready=false;
        assert_eq!(i.matches(tuple())[0].availability,Availability::DeclaredCompatible);
    }
}
