//! Read-only PE RT_DIALOG template recognition. Dialog units are not pixels.
//! Supports standard and extended templates; never instantiates controls.
use crate::{ReadSession,pe_resources as res};
use std::io::{self,Read,Seek};
pub const MAX_PAYLOAD:usize=1024*1024;
pub const MAX_TOTAL:usize=8*1024*1024;
pub const MAX_CONTROLS:usize=4096;
pub const MAX_TEXT_UNITS:usize=32768;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Kind,Length,Truncated,Header,ControlBudget,TextBudget,Trailing}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Field{None,Ordinal(u16),Text(Vec<u16>)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ControlKind{Button,Edit,Static,ListBox,ScrollBar,ComboBox,Custom}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Rect{pub x:i16,pub y:i16,pub width:i16,pub height:i16}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Font{pub point_size:u16,pub weight:Option<u16>,pub italic:Option<u8>,pub charset:Option<u8>,pub face:Vec<u16>}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Control{
    pub offset:u32,pub id:u32,pub help_id:Option<u32>,pub style:u32,pub ex_style:u32,pub rect:Rect,
    pub class:Field,pub kind:ControlKind,pub title:Field,pub creation_data:Vec<u8>,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Dialog{
    pub extended:bool,pub help_id:Option<u32>,pub style:u32,pub ex_style:u32,pub rect:Rect,
    pub menu:Field,pub class:Field,pub title:Vec<u16>,pub font:Option<Font>,pub controls:Vec<Control>,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Entry{pub resource:res::Resource,pub dialog:Result<Dialog,Error>}
#[derive(Debug,PartialEq,Eq)]
pub enum Report{Inventory(res::Report),Checked(Vec<Entry>),Budget}
struct Reader<'a>{b:&'a[u8],at:usize}
impl Reader<'_>{
    fn take(&mut self,n:usize)->Result<&[u8],Error>{
        let end=self.at.checked_add(n).ok_or(Error::Length)?;
        let v=self.b.get(self.at..end).ok_or(Error::Truncated)?;
        self.at=end;Ok(v)
    }
    fn u8(&mut self)->Result<u8,Error>{Ok(self.take(1)?[0])}
    fn u16(&mut self)->Result<u16,Error>{Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))}
    fn u32(&mut self)->Result<u32,Error>{Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))}
    fn rect(&mut self)->Result<Rect,Error>{
        Ok(Rect{x:self.u16()? as i16,y:self.u16()? as i16,width:self.u16()? as i16,height:self.u16()? as i16})
    }
    fn align4(&mut self)->Result<(),Error>{let n=(4-self.at%4)%4;self.take(n)?;Ok(())}
    fn text_from(&mut self,mut first:u16)->Result<Vec<u16>,Error>{
        let mut s=Vec::new();
        while first!=0{
            if s.len()>=MAX_TEXT_UNITS{return Err(Error::TextBudget)}
            s.push(first);first=self.u16()?;
        }
        Ok(s)
    }
    fn text(&mut self)->Result<Vec<u16>,Error>{let first=self.u16()?;self.text_from(first)}
    fn field(&mut self)->Result<Field,Error>{
        match self.u16()?{0=>Ok(Field::None),0xffff=>Ok(Field::Ordinal(self.u16()?)),n=>Ok(Field::Text(self.text_from(n)?))}
    }
}
fn control_kind(f:&Field)->ControlKind{
    use ControlKind::*;
    match f{
        Field::Ordinal(n)=>match n{0x80=>Button,0x81=>Edit,0x82=>Static,0x83=>ListBox,0x84=>ScrollBar,0x85=>ComboBox,_=>Custom},
        Field::Text(s)=>match String::from_utf16(s).ok().map(|s|s.to_ascii_lowercase()).as_deref(){
            Some("button")=>Button,Some("edit")=>Edit,Some("static")=>Static,Some("listbox")=>ListBox,
            Some("scrollbar")=>ScrollBar,Some("combobox")=>ComboBox,_=>Custom,
        },
        Field::None=>Custom,
    }
}
pub fn decode(resource:&res::Resource,b:&[u8])->Result<Dialog,Error>{
    if resource.kind!=res::Kind::Dialog||resource.resource_type!=res::Identifier::Id(5){return Err(Error::Kind)}
    if b.len()>MAX_PAYLOAD||b.len()!=resource.size as usize{return Err(Error::Length)}
    let mut r=Reader{b,at:0};
    let extended=b.get(2..4)==Some(&[0xff,0xff]);
    let (help_id,style,ex_style,count)=if extended{
        if r.u16()?!=1||r.u16()?!=0xffff{return Err(Error::Header)}
        let help=r.u32()?;let ex=r.u32()?;let style=r.u32()?;
        (Some(help),style,ex,r.u16()? as usize)
    }else{
        let style=r.u32()?;let ex=r.u32()?;(None,style,ex,r.u16()? as usize)
    };
    if count>MAX_CONTROLS{return Err(Error::ControlBudget)}
    let rect=r.rect()?;let menu=r.field()?;let class=r.field()?;let title=r.text()?;
    let font=if style&0x40!=0{
        let point_size=r.u16()?;
        let (weight,italic,charset)=if extended{(Some(r.u16()?),Some(r.u8()?),Some(r.u8()?))}else{(None,None,None)};
        Some(Font{point_size,weight,italic,charset,face:r.text()?})
    }else{None};
    let mut controls=Vec::with_capacity(count);
    for _ in 0..count{
        r.align4()?;
        let offset=r.at as u32;
        let (help_id,style,ex_style)=if extended{
            let help=r.u32()?;let ex=r.u32()?;let style=r.u32()?;(Some(help),style,ex)
        }else{let style=r.u32()?;let ex=r.u32()?;(None,style,ex)};
        let rect=r.rect()?;
        let id=if extended{r.u32()?}else{u32::from(r.u16()?)};
        let class=r.field()?;let kind=control_kind(&class);let title=r.field()?;
        let n=r.u16()? as usize;
        // Standard templates count the size WORD itself; extended templates
        // count the following creation-data bytes only.
        let data_len=if !extended&&n!=0{n.checked_sub(2).ok_or(Error::Header)?}else{n};
        let creation_data=r.take(data_len)?.to_vec();
        controls.push(Control{offset,id,help_id,style,ex_style,rect,class,kind,title,creation_data});
    }
    let rest=&b[r.at..];
    if rest.len()>3||rest.iter().any(|&v|v!=0){return Err(Error::Trailing)}
    Ok(Dialog{extended,help_id,style,ex_style,rect,menu,class,title,font,controls})
}
pub fn inspect<R:Read+Seek>(s:&mut ReadSession<R>)->io::Result<Report>{
    let resources=match res::inspect(s)?{res::Report::Checked(r)=>r,other=>return Ok(Report::Inventory(other))};
    let mut total=0usize;
    let mut entries=Vec::new();
    for resource in resources.into_iter().filter(|r|r.kind==res::Kind::Dialog){
        let size=resource.size as usize;
        if size>MAX_PAYLOAD{return Ok(Report::Budget)}
        total=match total.checked_add(size){Some(n) if n<=MAX_TOTAL=>n,_=>return Ok(Report::Budget)};
        s.cancellation.check()?;
        let bytes=s.read_window(resource.file_offset,size)?.bytes;
        entries.push(Entry{dialog:decode(&resource,&bytes),resource});
    }
    s.cancellation.check()?;Ok(Report::Checked(entries))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn w(b:&mut Vec<u8>,n:u16){b.extend_from_slice(&n.to_le_bytes())}
    fn d(b:&mut Vec<u8>,n:u32){b.extend_from_slice(&n.to_le_bytes())}
    fn text(b:&mut Vec<u8>,s:&str){for n in s.encode_utf16(){w(b,n)}w(b,0)}
    fn rect(b:&mut Vec<u8>,v:[i16;4]){for n in v{w(b,n as u16)}}
    fn align(b:&mut Vec<u8>){while b.len()%4!=0{b.push(0)}}
    fn fixture(extended:bool)->Vec<u8>{
        let mut b=Vec::new();
        if extended{w(&mut b,1);w(&mut b,0xffff);d(&mut b,17);d(&mut b,0);d(&mut b,0x40)}
        else{d(&mut b,0x40);d(&mut b,0)}
        w(&mut b,1);rect(&mut b,[0,0,180,90]);w(&mut b,0);w(&mut b,0);text(&mut b,"Configuração");
        w(&mut b,9);if extended{w(&mut b,400);b.extend_from_slice(&[0,1]);}text(&mut b,"Segoe UI");
        align(&mut b);
        if extended{d(&mut b,99);d(&mut b,0);d(&mut b,0x50010000)}
        else{d(&mut b,0x50010000);d(&mut b,0)}
        rect(&mut b,[-2,5,60,14]);if extended{d(&mut b,70000)}else{w(&mut b,100)}
        w(&mut b,0xffff);w(&mut b,0x80);text(&mut b,"Salvar");
        w(&mut b,if extended{3}else{5});b.extend_from_slice(&[1,2,3]);b
    }
    fn resource(b:&[u8])->res::Resource{
        res::Resource{resource_type:res::Identifier::Id(5),name:res::Identifier::Id(1),language:res::Identifier::Id(1046),
            kind:res::Kind::Dialog,data_rva:0x1000,file_offset:0x200,size:b.len() as u32,code_page:0}
    }
    fn parse(b:&[u8])->Result<Dialog,Error>{decode(&resource(b),b)}
    #[test]fn standard_dialog_has_exact_control_fields(){
        let b=fixture(false);let p=parse(&b).unwrap();
        assert!(!p.extended);assert_eq!(String::from_utf16(&p.title).unwrap(),"Configuração");
        assert_eq!(p.rect.width,180);let c=&p.controls[0];
        assert_eq!(c.kind,ControlKind::Button);assert_eq!(c.id,100);assert_eq!(c.rect.x,-2);
        assert_eq!(c.title,Field::Text("Salvar".encode_utf16().collect()));assert_eq!(c.creation_data,vec![1,2,3]);
        assert_eq!(c.offset%4,0);assert_eq!(p.font.unwrap().point_size,9);
    }
    #[test]fn extended_preserves_full_ids_and_font_attributes(){
        let p=parse(&fixture(true)).unwrap();assert!(p.extended);assert_eq!(p.help_id,Some(17));
        assert_eq!(p.controls[0].id,70000);assert_eq!(p.controls[0].help_id,Some(99));
        assert_eq!(p.controls[0].creation_data,vec![1,2,3]);assert_eq!(p.font.unwrap().weight,Some(400));
    }
    #[test]fn every_truncated_prefix_is_rejected(){
        for extended in [false,true]{let b=fixture(extended);for n in 0..b.len(){assert!(parse(&b[..n]).is_err(),"prefix {n}");}}
    }
    #[test]fn unknown_classes_are_not_invented(){
        assert_eq!(control_kind(&Field::Ordinal(0x90)),ControlKind::Custom);
        assert_eq!(control_kind(&Field::Text("EDIT".encode_utf16().collect())),ControlKind::Edit);
        assert_eq!(control_kind(&Field::Text("custom".encode_utf16().collect())),ControlKind::Custom);
    }
    #[test]fn count_and_extended_version_bounded(){
        let mut b=fixture(false);b[8..10].copy_from_slice(&4097u16.to_le_bytes());assert_eq!(parse(&b),Err(Error::ControlBudget));
        let mut b=fixture(true);b[0]=2;assert_eq!(parse(&b),Err(Error::Header));
    }
    #[test]fn trailing_non_padding_and_wrong_extent_rejected(){
        let mut b=fixture(false);b.push(1);assert_eq!(parse(&b),Err(Error::Trailing));
        let b=fixture(true);let mut r=resource(&b);r.size+=1;assert_eq!(decode(&r,&b),Err(Error::Length));
    }
    #[test]fn no_font_and_empty_dialog_supported(){
        let mut b=Vec::new();d(&mut b,0);d(&mut b,0);w(&mut b,0);rect(&mut b,[0,0,0,0]);
        w(&mut b,0);w(&mut b,0);w(&mut b,0);
        let p=parse(&b).unwrap();assert!(p.font.is_none());assert!(p.controls.is_empty());
    }
}
