//! Exact declared resource references in PE icon groups and dialog templates.
//! No runtime language fallback, executable code search or heuristic links.
//! A resolved edge proves a directory identity, not a valid image/menu payload.
use crate::{ReadSession,pe_resources as res,pe_resource_images as images,pe_resource_dialogs as dialogs};
use std::{collections::BTreeMap,io::{self,Read,Seek}};
pub const MAX_EDGES:usize=32768;
pub const MAX_TOTAL_BYTES:usize=8*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{DuplicateIdentity,Budget,Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Site{GroupIcon{entry:usize},DialogMenu,DialogControl{offset:u32,id:u32}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Resolution{Exact{target:usize},SizeMismatch{target:usize,declared:u32,actual:u32},OtherLanguages,Missing}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Edge{
    pub source:usize,pub site:Site,pub target_type:u16,pub target_name:res::Identifier,pub resolution:Resolution,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SourceIssue{Image(images::Error),Dialog(dialogs::Error),NameBudget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Problem{pub source:usize,pub issue:SourceIssue}
#[derive(Debug,PartialEq,Eq)]
pub struct Graph{pub resources:Vec<res::Resource>,pub edges:Vec<Edge>,pub problems:Vec<Problem>}
impl Graph{
    pub fn incoming(&self,target:usize)->impl Iterator<Item=&Edge>{
        self.edges.iter().filter(move |e|matches!(e.resolution,Resolution::Exact{target:t}|Resolution::SizeMismatch{target:t,..} if t==target))
    }
}
#[derive(Debug,PartialEq,Eq)]
pub enum Report{Inventory(res::Report),Checked(Graph),Rejected(Error)}
type Index=BTreeMap<(res::Identifier,res::Identifier),BTreeMap<res::Identifier,usize>>;
struct Builder<'a>{resources:&'a[res::Resource],index:Index,edges:Vec<Edge>,problems:Vec<Problem>}
impl<'a> Builder<'a>{
    fn new(resources:&'a[res::Resource])->Result<Self,Error>{
        if resources.len()>res::MAX_ENTRIES{return Err(Error::Budget)}
        let mut index=Index::new();
        for (i,r) in resources.iter().enumerate(){
            if index.entry((r.resource_type.clone(),r.name.clone())).or_default().insert(r.language.clone(),i).is_some(){return Err(Error::DuplicateIdentity)}
        }
        Ok(Self{resources,index,edges:Vec::new(),problems:Vec::new()})
    }
    fn edge(&mut self,source:usize,site:Site,ty:u16,name:res::Identifier,size:Option<u32>)->Result<(),Error>{
        if self.edges.len()>=MAX_EDGES{return Err(Error::Budget)}
        let src=self.resources.get(source).ok_or(Error::Invariant)?;
        if matches!(&name,res::Identifier::Name(n) if n.len()>res::MAX_NAME_UNITS){
            self.problems.push(Problem{source,issue:SourceIssue::NameBudget});return Ok(())
        }
        let resolution=match self.index.get(&(res::Identifier::Id(ty),name.clone())){
            None=>Resolution::Missing,
            Some(languages)=>match languages.get(&src.language){
                None=>Resolution::OtherLanguages,
                Some(&target)=>{
                    let actual=self.resources.get(target).ok_or(Error::Invariant)?.size;
                    match size{
                        Some(declared) if declared!=actual=>Resolution::SizeMismatch{target,declared,actual},
                        _=>Resolution::Exact{target},
                    }
                }
            }
        };
        self.edges.push(Edge{source,site,target_type:ty,target_name:name,resolution});Ok(())
    }
    fn group(&mut self,source:usize,entries:&[images::GroupEntry])->Result<(),Error>{
        for (entry,e) in entries.iter().enumerate(){
            self.edge(source,Site::GroupIcon{entry},3,res::Identifier::Id(e.image_id),Some(e.declared_size))?;
        }
        Ok(())
    }
    fn dialog(&mut self,source:usize,d:&dialogs::Dialog)->Result<(),Error>{
        if let Some(name)=identifier(&d.menu){self.edge(source,Site::DialogMenu,4,name,None)?;}
        for c in &d.controls{
            if c.kind!=dialogs::ControlKind::Static{continue}
            // SS_TYPEMASK 0x1f; SS_ICON=3 and SS_BITMAP=14.
            let ty=match c.style&0x1f{3=>14,14=>2,_=>continue};
            // Limit image links to explicit ordinal fields; strings may be
            // interpreted as display text or custom names by other controls.
            if let dialogs::Field::Ordinal(id)=&c.title{
                self.edge(source,Site::DialogControl{offset:c.offset,id:c.id},ty,res::Identifier::Id(*id),None)?;
            }
        }
        Ok(())
    }
    fn payload(&mut self,source:usize,bytes:&[u8])->Result<(),Error>{
        let r=self.resources.get(source).ok_or(Error::Invariant)?;
        match r.kind{
            res::Kind::GroupIcon=>match images::decode(r,bytes){
                Ok(images::Metadata::Group(g))=>self.group(source,&g)?,
                Ok(_)=>return Err(Error::Invariant),
                Err(e)=>self.problems.push(Problem{source,issue:SourceIssue::Image(e)}),
            },
            res::Kind::Dialog=>match dialogs::decode(r,bytes){
                Ok(d)=>self.dialog(source,&d)?,
                Err(e)=>self.problems.push(Problem{source,issue:SourceIssue::Dialog(e)}),
            },
            _=>return Err(Error::Invariant),
        }
        Ok(())
    }
}
fn identifier(f:&dialogs::Field)->Option<res::Identifier>{
    match f{dialogs::Field::None=>None,dialogs::Field::Ordinal(n)=>Some(res::Identifier::Id(*n)),dialogs::Field::Text(s)=>Some(res::Identifier::Name(s.clone()))}
}
pub fn inspect<R:Read+Seek>(s:&mut ReadSession<R>)->io::Result<Report>{
    let resources=match res::inspect(s)?{res::Report::Checked(r)=>r,other=>return Ok(Report::Inventory(other))};
    let mut builder=match Builder::new(&resources){Ok(b)=>b,Err(e)=>return Ok(Report::Rejected(e))};
    let mut total=0usize;
    for (i,r) in resources.iter().enumerate(){
        if !matches!(r.kind,res::Kind::GroupIcon|res::Kind::Dialog){continue}
        let size=r.size as usize;
        if size>crate::MAX_WINDOW_BYTES{return Ok(Report::Rejected(Error::Budget))}
        total=match total.checked_add(size){Some(n) if n<=MAX_TOTAL_BYTES=>n,_=>return Ok(Report::Rejected(Error::Budget))};
        s.cancellation.check()?;
        let bytes=s.read_window(r.file_offset,size)?.bytes;
        if let Err(e)=builder.payload(i,&bytes){return Ok(Report::Rejected(e))}
    }
    s.cancellation.check()?;
    let Builder{edges,problems,..}=builder;
    Ok(Report::Checked(Graph{resources,edges,problems}))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn r(ty:u16,id:u16,lang:u16,kind:res::Kind,size:u32)->res::Resource{
        res::Resource{resource_type:res::Identifier::Id(ty),name:res::Identifier::Id(id),language:res::Identifier::Id(lang),kind,data_rva:0x1000,file_offset:0x200,size,code_page:0}
    }
    fn group(id:u16,size:u32)->Vec<u8>{
        let mut b=vec![0;20];b[2]=1;b[4]=1;b[6]=32;b[7]=32;
        b[14..18].copy_from_slice(&size.to_le_bytes());b[18..20].copy_from_slice(&id.to_le_bytes());b
    }
    #[test]fn exact_group_child_and_size_mismatch(){
        let resources=vec![r(14,1,1046,res::Kind::GroupIcon,20),r(3,7,1046,res::Kind::Icon,128)];
        let mut b=Builder::new(&resources).unwrap();b.payload(0,&group(7,128)).unwrap();
        b.payload(0,&group(7,64)).unwrap();
        assert_eq!(b.edges[0].resolution,Resolution::Exact{target:1});
        assert_eq!(b.edges[1].resolution,Resolution::SizeMismatch{target:1,declared:64,actual:128});
    }
    #[test]fn no_automatic_language_fallback_or_wrong_type(){
        let resources=vec![r(14,1,1046,res::Kind::GroupIcon,20),r(3,7,1033,res::Kind::Icon,128),r(2,8,1046,res::Kind::Bitmap,128)];
        let mut b=Builder::new(&resources).unwrap();b.payload(0,&group(7,128)).unwrap();b.payload(0,&group(8,128)).unwrap();
        assert_eq!(b.edges[0].resolution,Resolution::OtherLanguages);assert_eq!(b.edges[1].resolution,Resolution::Missing);
    }
    fn dialog()->dialogs::Dialog{
        use dialogs::*;
        let rect=Rect{x:0,y:0,width:10,height:10};
        let control=|offset,id,style,kind,title|Control{offset,id,help_id:None,style,ex_style:0,rect,class:Field::None,kind,title,creation_data:Vec::new()};
        Dialog{extended:false,help_id:None,style:0,ex_style:0,rect,menu:Field::Ordinal(9),class:Field::None,title:Vec::new(),font:None,
            controls:vec![control(32,1,3,ControlKind::Static,Field::Ordinal(7)),control(64,2,14,ControlKind::Static,Field::Ordinal(8)),
                control(96,3,3,ControlKind::Button,Field::Ordinal(7)),control(128,4,0,ControlKind::Static,Field::Ordinal(7)),
                control(160,5,3,ControlKind::Static,Field::Text(vec![65]))]}
    }
    #[test]fn dialog_maps_only_declared_menu_and_static_images(){
        let resources=vec![r(5,1,1046,res::Kind::Dialog,0),r(14,7,1046,res::Kind::GroupIcon,20),r(2,8,1046,res::Kind::Bitmap,128),r(4,9,1046,res::Kind::Menu,64)];
        let mut b=Builder::new(&resources).unwrap();b.dialog(0,&dialog()).unwrap();
        assert_eq!(b.edges.len(),3);
        assert_eq!(b.edges[0].resolution,Resolution::Exact{target:3});
        assert_eq!(b.edges[1].site,Site::DialogControl{offset:32,id:1});
        assert_eq!(b.edges[1].resolution,Resolution::Exact{target:1});
        assert_eq!(b.edges[2].resolution,Resolution::Exact{target:2});
    }
    #[test]fn named_menu_uses_exact_utf16_identity(){
        let mut menu=r(4,9,1046,res::Kind::Menu,64);menu.name=res::Identifier::Name(vec![0x41,0xd800]);
        let resources=vec![r(5,1,1046,res::Kind::Dialog,0),menu];
        let mut b=Builder::new(&resources).unwrap();let mut d=dialog();d.menu=dialogs::Field::Text(vec![0x41,0xd800]);
        b.dialog(0,&d).unwrap();assert_eq!(b.edges[0].resolution,Resolution::Exact{target:1});
    }
    #[test]fn malformed_source_retains_problem_not_edges(){
        let resources=vec![r(14,1,1046,res::Kind::GroupIcon,20)];let mut b=Builder::new(&resources).unwrap();
        b.payload(0,&[0;20]).unwrap();assert!(b.edges.is_empty());assert_eq!(b.problems.len(),1);
    }
    #[test]fn duplicate_identity_is_rejected(){
        let resource=r(3,7,1046,res::Kind::Icon,128);let resources=vec![resource.clone(),resource];
        assert!(matches!(Builder::new(&resources),Err(Error::DuplicateIdentity)));
    }
    #[test]fn reverse_index_includes_inconsistent_references(){
        let resources=vec![r(14,1,1046,res::Kind::GroupIcon,20),r(3,7,1046,res::Kind::Icon,128)];
        let mut b=Builder::new(&resources).unwrap();b.payload(0,&group(7,64)).unwrap();
        let Builder{edges,problems,..}=b;
        let g=Graph{resources,edges,problems};
        assert_eq!(g.incoming(1).count(),1);assert_eq!(g.incoming(0).count(),0);
    }
}
