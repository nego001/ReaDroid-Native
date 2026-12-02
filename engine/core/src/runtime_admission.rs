//! Experimental 122A: deterministic admission planning only.
//! Grants and provider capabilities are caller declarations, NOT trusted
//! authorization or proof of isolation. No launcher, IO access or execution.
//! A Plan cannot be used as a security token. Real broker admission is future.
use crate::{Cancellation,ReadSession,pe_structure as pe};
use sha2::{Digest,Sha256};
use std::{io::{self,Cursor},sync::Arc};
pub const MAX_ARTIFACT:usize=16*1024*1024;
pub const MAX_CAPABILITIES:usize=64;
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Cpu{X86,X64,Arm64}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Format{Pe32,Pe32Plus,Elf,MachO}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Guest{Windows,Linux,MacOs}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Abi{Win32,Win64,WinArm64,SysV64}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Tuple{pub guest:Guest,pub cpu:Cpu,pub format:Format,pub abi:Abi}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Identity{pub sha256:[u8;32],pub length:usize,pub revision:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ArtifactError{Budget,Read(io::ErrorKind),Malformed,Unsupported,NotApplication}
pub struct Artifact{bytes:Arc<[u8]>,identity:Identity,tuple:Tuple}
impl Artifact{
    pub fn inspect(source:&[u8],revision:u64)->Result<Self,ArtifactError>{
        if source.len()>MAX_ARTIFACT{return Err(ArtifactError::Budget)}
        let bytes:Arc<[u8]>=Arc::from(source);
        let mut session=ReadSession::new(Cursor::new(bytes.as_ref()),bytes.len() as u64,MAX_ARTIFACT as u64,Cancellation::default());
        let image=match pe::inspect(&mut session).map_err(|e|ArtifactError::Read(e.kind()))?{
            pe::Verdict::Checked(i)=>i,pe::Verdict::Malformed(_)=>return Err(ArtifactError::Malformed),
            pe::Verdict::Unsupported(_)=>return Err(ArtifactError::Unsupported),
        };
        // PE executable-image flag and non-DLL role; this is still only
        // header-based classification, not a loader compatibility guarantee.
        if image.characteristics&2==0||image.characteristics&0x2000!=0||image.entry_rva==0||
            !image.sections.iter().any(|s|s.characteristics&0x20000000!=0&&image.entry_rva>=s.rva&&
                image.entry_rva-s.rva<s.raw_size){return Err(ArtifactError::NotApplication)}
        let (cpu,format,abi)=match (image.machine,image.kind){
            (0x14c,pe::Kind::Pe32)=>(Cpu::X86,Format::Pe32,Abi::Win32),
            (0x8664,pe::Kind::Pe32Plus)=>(Cpu::X64,Format::Pe32Plus,Abi::Win64),
            (0xaa64,pe::Kind::Pe32Plus)=>(Cpu::Arm64,Format::Pe32Plus,Abi::WinArm64),
            _=>return Err(ArtifactError::Unsupported),
        };
        let identity=Identity{sha256:Sha256::digest(bytes.as_ref()).into(),length:bytes.len(),revision};
        Ok(Self{bytes,identity,tuple:Tuple{guest:Guest::Windows,cpu,format,abi}})
    }
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn identity(&self)->Identity{self.identity}
    pub fn tuple(&self)->Tuple{self.tuple}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Operation{Inspect,Execute}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Grant{pub granted:bool,pub revoked:bool,pub project:u64,pub artifact:Identity,pub provider:u64,
    pub operation:Operation,pub valid_from:u64,pub valid_until:u64,pub maximum:Limits}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub wall_ms:u64,pub cpu_ms:u64,pub memory_bytes:u64,pub output_bytes:u64,pub io_bytes:u64,pub processes:u32}
impl Limits{
    fn valid(self)->bool{
        (1..=300000).contains(&self.wall_ms)&&(1..=self.wall_ms).contains(&self.cpu_ms)&&
        (1..=2*1024*1024*1024).contains(&self.memory_bytes)&&(1..=16*1024*1024).contains(&self.output_bytes)&&
        (1..=128*1024*1024).contains(&self.io_bytes)&&(1..=16).contains(&self.processes)
    }
    fn within(self,b:Self)->bool{self.wall_ms<=b.wall_ms&&self.cpu_ms<=b.cpu_ms&&self.memory_bytes<=b.memory_bytes&&
        self.output_bytes<=b.output_bytes&&self.io_bytes<=b.io_bytes&&self.processes<=b.processes}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Policy{pub limits:Limits,pub network:bool,pub host_files:bool,pub host_credentials:bool,pub privileged:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Target{pub tuple:Tuple,pub provider:u64,pub capability_revision:u64,pub project:u64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Provider{pub id:u64,pub revision:u64,pub ready:bool,pub isolated:bool,pub enforces_limits:bool,
    pub network_blocked:bool,pub host_files_blocked:bool,pub credentials_blocked:bool,pub privilege_blocked:bool,
    pub maximum:Limits,pub tuples:Vec<Tuple>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Denial{Grant,Policy,Capability}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Verdict{Denied(Denial),Unsupported,Unavailable,Planned(Plan)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Plan{artifact:Identity,target:Target,policy:Policy,admitted_at:u64,expires:u64}
impl Plan{
    pub fn artifact(&self)->Identity{self.artifact}
    pub fn target(&self)->Target{self.target}
    pub fn policy(&self)->Policy{self.policy}
    pub fn admitted_at(&self)->u64{self.admitted_at}
    pub fn expires(&self)->u64{self.expires}
}
/// Explicit precedence: authorization, policy, target tuple, availability,
/// capability shape/enforcement, supported tuple. Caller supplies logical time;
/// no trusted clock or authorization store exists in this prototype.
pub fn admit(a:&Artifact,t:Target,g:Grant,p:Policy,v:&Provider,now:u64)->Verdict{
    if !g.granted||g.revoked||g.project==0||g.project!=t.project||g.artifact!=a.identity()||
        g.provider==0||g.provider!=t.provider||g.operation!=Operation::Execute||
        g.valid_from>=g.valid_until||now<g.valid_from||now>=g.valid_until{
        return Verdict::Denied(Denial::Grant)
    }
    if !p.limits.valid()||!g.maximum.valid()||!p.limits.within(g.maximum)||p.network||p.host_files||p.host_credentials||p.privileged{
        return Verdict::Denied(Denial::Policy)
    }
    if t.tuple!=a.tuple(){return Verdict::Unsupported}
    if !v.ready||v.id!=t.provider||v.revision==0||v.revision!=t.capability_revision{return Verdict::Unavailable}
    if v.tuples.is_empty()||v.tuples.len()>MAX_CAPABILITIES||!v.maximum.valid()||!p.limits.within(v.maximum)||
        !v.isolated||!v.enforces_limits||!v.network_blocked||!v.host_files_blocked||!v.credentials_blocked||!v.privilege_blocked{
        return Verdict::Denied(Denial::Capability)
    }
    let mut seen=std::collections::BTreeSet::new();
    if v.tuples.iter().any(|t|!seen.insert(*t)){return Verdict::Denied(Denial::Capability)}
    if !seen.contains(&t.tuple){return Verdict::Unsupported}
    Verdict::Planned(Plan{artifact:a.identity(),target:t,policy:p,admitted_at:now,expires:g.valid_until})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
    fn fixture()->Vec<u8>{
        let mut b=vec![0;0x400];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,0x8664);w(&mut b,0x86,1);w(&mut b,0x94,240);w(&mut b,0x96,2);
        let o=0x98;w(&mut b,o,0x20b);d(&mut b,o+16,0x1000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x2000);d(&mut b,o+60,0x200);d(&mut b,o+108,16);
        let s=o+240;b[s..s+5].copy_from_slice(b".text");d(&mut b,s+8,1);d(&mut b,s+12,0x1000);
        d(&mut b,s+16,0x200);d(&mut b,s+20,0x200);d(&mut b,s+36,0x60000020);b[0x200]=0xc3;b
    }
    fn setup()->(Artifact,Target,Grant,Policy,Provider){
        let a=Artifact::inspect(&fixture(),7).unwrap();
        let limits=Limits{wall_ms:1000,cpu_ms:500,memory_bytes:64*1024*1024,output_bytes:4096,io_bytes:65536,processes:1};
        let t=Target{tuple:a.tuple(),provider:1,capability_revision:3,project:2};
        let g=Grant{granted:true,revoked:false,project:2,artifact:a.identity(),provider:1,operation:Operation::Execute,valid_from:10,valid_until:20,maximum:limits};
        let p=Policy{limits,network:false,host_files:false,host_credentials:false,privileged:false};
        let v=Provider{id:1,revision:3,ready:true,isolated:true,enforces_limits:true,network_blocked:true,host_files_blocked:true,credentials_blocked:true,privilege_blocked:true,maximum:limits,tuples:vec![a.tuple()]};
        (a,t,g,p,v)
    }
    #[test]fn exact_match_is_only_plan(){
        let (a,t,g,p,v)=setup();let Verdict::Planned(plan)=admit(&a,t,g,p,&v,10)else{panic!("plan")};
        assert_eq!(plan.artifact(),a.identity());assert_eq!(plan.target(),t);assert_eq!(plan.expires(),20);assert_eq!(plan.admitted_at(),10);
    }
    #[test]fn artifact_owns_exact_bytes_and_revision(){
        let mut b=fixture();let a=Artifact::inspect(&b,7).unwrap();b[0x201]=1;
        let changed=Artifact::inspect(&b,7).unwrap();assert_ne!(a.identity().sha256,changed.identity().sha256);assert_eq!(a.bytes()[0x201],0);
        assert_ne!(a.identity(),Artifact::inspect(a.bytes(),8).unwrap().identity());
    }
    #[test]fn rejects_library_bad_machine_and_noncode_entry(){
        let mut b=fixture();w(&mut b,0x96,0x2002);assert!(matches!(Artifact::inspect(&b,0),Err(ArtifactError::NotApplication)));
        let mut b=fixture();w(&mut b,0x84,0x14c);assert!(matches!(Artifact::inspect(&b,0),Err(ArtifactError::Unsupported)));
        let mut b=fixture();d(&mut b,0x98+240+36,0x40000040);assert!(matches!(Artifact::inspect(&b,0),Err(ArtifactError::NotApplication)));
        assert!(Artifact::inspect(b"PK\x03\x04",0).is_err());
    }
    #[test]fn grant_rejects_scope_revision_revocation_and_expiry(){
        let (a,t,g,p,v)=setup();let deny=Verdict::Denied(Denial::Grant);
        for bad in [Grant{granted:false,..g},Grant{revoked:true,..g},Grant{project:9,..g},Grant{provider:2,..g},
            Grant{operation:Operation::Inspect,..g},Grant{artifact:Identity{revision:8,..g.artifact},..g},
            Grant{artifact:Identity{sha256:[0;32],..g.artifact},..g}]{
            assert_eq!(admit(&a,t,bad,p,&v,10),deny);
        }
        assert_eq!(admit(&a,t,g,p,&v,9),deny);assert_eq!(admit(&a,t,g,p,&v,20),deny);
    }
    #[test]fn policy_rejects_privilege_network_and_excess(){
        let (a,t,g,p,v)=setup();let deny=Verdict::Denied(Denial::Policy);
        for bad in [Policy{network:true,..p},Policy{host_files:true,..p},Policy{host_credentials:true,..p},Policy{privileged:true,..p},
            Policy{limits:Limits{wall_ms:0,..p.limits},..p},Policy{limits:Limits{cpu_ms:1001,..p.limits},..p},
            Policy{limits:Limits{memory_bytes:p.limits.memory_bytes+1,..p.limits},..p}]{
            assert_eq!(admit(&a,t,g,bad,&v,10),deny);
        }
    }
    #[test]fn exact_tuple_mismatch_is_unsupported(){
        let (a,t,g,p,v)=setup();for tuple in [Tuple{guest:Guest::Linux,..t.tuple},Tuple{cpu:Cpu::X86,..t.tuple},
            Tuple{abi:Abi::Win32,..t.tuple},Tuple{format:Format::Elf,..t.tuple}]{
            assert_eq!(admit(&a,Target{tuple,..t},g,p,&v,10),Verdict::Unsupported);
        }
    }
    #[test]fn provider_availability_revision_and_identity(){
        let (a,t,g,p,v)=setup();for bad in [Provider{ready:false,..v.clone()},Provider{id:9,..v.clone()},Provider{revision:2,..v.clone()}]{
            assert_eq!(admit(&a,t,g,p,&bad,10),Verdict::Unavailable);
        }
    }
    #[test]fn capability_claims_fail_closed(){
        let (a,t,g,p,v)=setup();for bad in [Provider{isolated:false,..v.clone()},Provider{enforces_limits:false,..v.clone()},
            Provider{network_blocked:false,..v.clone()},Provider{host_files_blocked:false,..v.clone()},Provider{credentials_blocked:false,..v.clone()},
            Provider{privilege_blocked:false,..v.clone()},Provider{tuples:vec![t.tuple,t.tuple],..v.clone()},
            Provider{maximum:Limits{processes:0,..v.maximum},..v.clone()}]{
            assert_eq!(admit(&a,t,g,p,&bad,10),Verdict::Denied(Denial::Capability));
        }
        let bad=Provider{tuples:vec![Tuple{guest:Guest::Linux,..t.tuple}],..v};
        assert_eq!(admit(&a,t,g,p,&bad,10),Verdict::Unsupported);
    }
}
