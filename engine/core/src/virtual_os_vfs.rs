//! 124D: canonical, case-sensitive, guest-only in-memory filesystem.
//! No host paths, links, mounts of host storage, permissions inheritance,
//! executable loading, persistence or native filesystem calls.
use std::collections::BTreeMap;
pub const MAX_NODES:usize=4096;
pub const MAX_PATH:usize=256;
pub const MAX_COMPONENT:usize=64;
pub const MAX_FILE:usize=1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Path,Root,Exists,Missing,NotDirectory,NotFile,NotEmpty,Capacity,Budget,Range,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub nodes:usize,pub bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Usage{pub nodes:usize,pub bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Kind{Directory,File}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Entry{pub path:String,pub kind:Kind,pub bytes:usize}
enum Node{Directory,File(Vec<u8>)}
pub(crate) struct Tree{limits:Limits,used:usize,nodes:BTreeMap<String,Node>}
fn validate(path:&str)->Result<(),Error>{
    if path=="/"{return Ok(())}
    if path.len()>MAX_PATH||!path.starts_with('/')||path.ends_with('/'){return Err(Error::Path)}
    for part in path[1..].split('/'){
        if part.is_empty()||part=="."||part==".."||part.len()>MAX_COMPONENT||
            !part.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.')){return Err(Error::Path)}
    }
    Ok(())
}
fn parent(path:&str)->&str{let i=path.rfind('/').unwrap_or(0);if i==0{"/"}else{&path[..i]}}
fn meta(path:&str,node:&Node)->Entry{
    let (kind,bytes)=match node{Node::Directory=>(Kind::Directory,0),Node::File(b)=>(Kind::File,b.len())};
    Entry{path:path.to_owned(),kind,bytes}
}
impl Tree{
    pub(crate) fn new(limits:Limits)->Result<Self,Error>{
        if limits.nodes==0||limits.nodes>MAX_NODES||limits.bytes==0||
            limits.bytes as u64>crate::virtual_os_kernel::MAX_FILE_BYTES{return Err(Error::Limits)}
        let mut nodes=BTreeMap::new();nodes.insert("/".into(),Node::Directory);
        Ok(Self{limits,used:0,nodes})
    }
    pub(crate) fn usage(&self)->Usage{Usage{nodes:self.nodes.len(),bytes:self.used}}
    pub(crate) fn empty(&self)->bool{self.nodes.len()==1&&self.used==0}
    fn admit(&self,path:&str)->Result<(),Error>{
        validate(path)?;
        if self.nodes.contains_key(path){return Err(Error::Exists)}
        match self.nodes.get(parent(path)){Some(Node::Directory)=>{},Some(_)=>return Err(Error::NotDirectory),None=>return Err(Error::Missing)}
        if self.nodes.len()>=self.limits.nodes{return Err(Error::Capacity)}
        Ok(())
    }
    pub(crate) fn mkdir(&mut self,path:&str)->Result<(),Error>{
        self.admit(path)?;self.nodes.insert(path.into(),Node::Directory);Ok(())
    }
    pub(crate) fn create(&mut self,path:&str,bytes:&[u8])->Result<(),Error>{
        self.admit(path)?;
        if bytes.len()>MAX_FILE{return Err(Error::Range)}
        let total=self.used.checked_add(bytes.len()).ok_or(Error::Overflow)?;
        if total>self.limits.bytes{return Err(Error::Budget)}
        self.nodes.insert(path.into(),Node::File(bytes.to_vec()));self.used=total;Ok(())
    }
    pub(crate) fn replace(&mut self,path:&str,bytes:&[u8])->Result<(),Error>{
        validate(path)?;
        let old=match self.nodes.get(path){Some(Node::File(b))=>b.len(),Some(_)=>return Err(Error::NotFile),None=>return Err(Error::Missing)};
        if bytes.len()>MAX_FILE{return Err(Error::Range)}
        let total=self.used.checked_sub(old).and_then(|v|v.checked_add(bytes.len())).ok_or(Error::Overflow)?;
        if total>self.limits.bytes{return Err(Error::Budget)}
        self.nodes.insert(path.into(),Node::File(bytes.to_vec()));self.used=total;Ok(())
    }
    pub(crate) fn read(&self,path:&str,offset:usize,length:usize)->Result<&[u8],Error>{
        validate(path)?;
        let b=match self.nodes.get(path){Some(Node::File(b))=>b,Some(_)=>return Err(Error::NotFile),None=>return Err(Error::Missing)};
        let end=offset.checked_add(length).ok_or(Error::Overflow)?;
        b.get(offset..end).ok_or(Error::Range)
    }
    pub(crate) fn list(&self,path:&str)->Result<Vec<Entry>,Error>{
        validate(path)?;
        match self.nodes.get(path){Some(Node::Directory)=>{},Some(_)=>return Err(Error::NotDirectory),None=>return Err(Error::Missing)}
        Ok(self.nodes.iter().filter(|(p,_)|p.as_str()!="/"&&parent(p)==path).map(|(p,n)|meta(p,n)).collect())
    }
    pub(crate) fn remove(&mut self,path:&str)->Result<(),Error>{
        validate(path)?;if path=="/"{return Err(Error::Root)}
        let bytes=match self.nodes.get(path){
            Some(Node::File(b))=>b.len(),
            Some(Node::Directory)=>{
                if self.nodes.keys().any(|p|p!="/"&&parent(p)==path){return Err(Error::NotEmpty)}
                0
            },
            None=>return Err(Error::Missing),
        };
        let total=self.used.checked_sub(bytes).ok_or(Error::Overflow)?;
        self.nodes.remove(path);self.used=total;Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn tree()->Tree{Tree::new(Limits{nodes:8,bytes:16}).unwrap()}
    #[test]fn hierarchy_listing_and_exact_reads(){
        let mut t=tree();t.mkdir("/app").unwrap();t.create("/app/a",&[1,2,3]).unwrap();t.create("/b",&[]).unwrap();
        assert_eq!(t.list("/").unwrap().iter().map(|e|e.path.as_str()).collect::<Vec<_>>(),vec!["/app","/b"]);
        assert_eq!(t.read("/app/a",1,2),Ok(&[2,3][..]));assert_eq!(t.read("/app/a",3,0),Ok(&[][..]));
        assert_eq!(t.read("/app/a",2,2),Err(Error::Range));assert_eq!(t.read("/app/a",1,usize::MAX),Err(Error::Overflow));
    }
    #[test]fn canonical_paths_and_no_host_aliases(){
        let mut t=tree();
        for p in ["a","//a","/a/","/a/../b","/./b","/a\\b","/C:/a","/a%2fb","/a\0b","/é"]{assert_eq!(t.mkdir(p),Err(Error::Path));}
        t.mkdir("/A").unwrap();t.mkdir("/a").unwrap();assert_eq!(t.usage().nodes,3);
    }
    #[test]fn parents_and_node_types_are_checked(){
        let mut t=tree();assert_eq!(t.create("/missing/x",&[]),Err(Error::Missing));
        t.create("/f",&[]).unwrap();assert_eq!(t.mkdir("/f/x"),Err(Error::NotDirectory));
        assert_eq!(t.mkdir("/f"),Err(Error::Exists));assert_eq!(t.read("/",0,0),Err(Error::NotFile));
        assert_eq!(t.list("/f"),Err(Error::NotDirectory));assert_eq!(t.replace("/",&[]),Err(Error::NotFile));
    }
    #[test]fn quotas_are_atomic_and_space_is_reusable(){
        let mut t=tree();t.create("/a",&[1;12]).unwrap();t.create("/b",&[2;4]).unwrap();
        let u=t.usage();assert_eq!(t.replace("/b",&[3;5]),Err(Error::Budget));assert_eq!(t.usage(),u);
        assert_eq!(t.read("/b",0,4),Ok(&[2;4][..]));t.replace("/a",&[4;2]).unwrap();
        t.replace("/b",&[5;14]).unwrap();assert_eq!(t.usage().bytes,16);
        t.remove("/a").unwrap();assert_eq!(t.usage().bytes,14);
    }
    #[test]fn nonempty_directories_and_root_cannot_be_removed(){
        let mut t=tree();t.mkdir("/d").unwrap();t.create("/d/a",&[1]).unwrap();
        assert_eq!(t.remove("/"),Err(Error::Root));assert_eq!(t.remove("/d"),Err(Error::NotEmpty));
        t.remove("/d/a").unwrap();t.remove("/d").unwrap();assert!(t.empty());
    }
    #[test]fn node_and_file_bounds(){
        let mut t=Tree::new(Limits{nodes:2,bytes:MAX_FILE+1}).unwrap();t.mkdir("/a").unwrap();
        assert_eq!(t.create("/b",&[]),Err(Error::Capacity));t.remove("/a").unwrap();
        assert_eq!(t.create("/b",&vec![0;MAX_FILE+1]),Err(Error::Range));assert!(t.empty());
        assert!(matches!(Tree::new(Limits{nodes:0,bytes:1}),Err(Error::Limits)));
    }
}
