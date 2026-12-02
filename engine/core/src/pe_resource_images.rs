//! Bounded PE bitmap/icon metadata recognition, not pixel decoding.
//! PNG recognition checks signature and IHDR only, not CRC or compressed data.
//! DIB support is intentionally limited to uncompressed 40-byte headers.
use crate::{ReadSession,pe_resources as res};
use std::io::{self,Read,Seek};
pub const MAX_GROUP_IMAGES:usize=256;
pub const MAX_PAYLOAD:usize=1024*1024;
pub const MAX_TOTAL:usize=8*1024*1024;
pub const MAX_DIMENSION:u32=16384;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Issue{Kind,Length,Header,Dimensions,Extent,GroupEntry}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Unsupported{Encoding,Header,Compression,PayloadBudget,TotalBudget,GroupBudget}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Malformed(Issue),Unsupported(Unsupported)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Encoding{PngHeader,Dib}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Image{pub encoding:Encoding,pub width:u32,pub height:u32,pub bits_per_pixel:u16,pub top_down:bool}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct GroupEntry{pub width:u16,pub height:u16,pub planes:u16,pub bits_per_pixel:u16,pub declared_size:u32,pub image_id:u16}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Metadata{Image(Image),Group(Vec<GroupEntry>)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Entry{pub resource:res::Resource,pub metadata:Result<Metadata,Error>}
#[derive(Debug,PartialEq,Eq)]
pub enum Report{Inventory(res::Report),Checked(Vec<Entry>),Unsupported(Unsupported)}
fn malformed(i:Issue)->Error{Error::Malformed(i)}
fn unsupported(i:Unsupported)->Error{Error::Unsupported(i)}
fn u16le(b:&[u8],i:usize)->u16{u16::from_le_bytes([b[i],b[i+1]])}
fn u32le(b:&[u8],i:usize)->u32{u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
fn u32be(b:&[u8],i:usize)->u32{u32::from_be_bytes(b[i..i+4].try_into().unwrap())}
fn dimensions(w:u32,h:u32)->Result<(),Error>{
    if w==0||h==0||w>MAX_DIMENSION||h>MAX_DIMENSION{return Err(malformed(Issue::Dimensions))}
    Ok(())
}
fn png(b:&[u8])->Result<Image,Error>{
    if b.len()<33{return Err(malformed(Issue::Length))}
    if u32be(b,8)!=13||&b[12..16]!=b"IHDR"{return Err(malformed(Issue::Header))}
    let w=u32be(b,16);let h=u32be(b,20);dimensions(w,h)?;
    let depth=b[24];let color=b[25];
    let channels=match (color,depth){
        (0,1|2|4|8|16)|(3,1|2|4|8)=>1,
        (2,8|16)=>3,(4,8|16)=>2,(6,8|16)=>4,
        _=>return Err(malformed(Issue::Header)),
    };
    if b[26]!=0||b[27]!=0||b[28]>1{return Err(malformed(Issue::Header))}
    Ok(Image{encoding:Encoding::PngHeader,width:w,height:h,bits_per_pixel:u16::from(depth)*channels,top_down:true})
}
fn dib(b:&[u8],icon:bool)->Result<Image,Error>{
    if b.len()<4{return Err(malformed(Issue::Length))}
    if u32le(b,0)!=40{return Err(unsupported(Unsupported::Header))}
    if b.len()<40{return Err(malformed(Issue::Length))}
    let w=u32le(b,4) as i32;let signed_h=u32le(b,8) as i32;
    if w<=0||signed_h==0||signed_h==i32::MIN{return Err(malformed(Issue::Dimensions))}
    let raw_h=signed_h.unsigned_abs();
    if icon&&(signed_h<0||raw_h%2!=0){return Err(malformed(Issue::Dimensions))}
    let h=if icon{raw_h/2}else{raw_h};
    dimensions(w as u32,h)?;
    let depth=u16le(b,14);
    if u16le(b,12)!=1||!matches!(depth,1|4|8|16|24|32){return Err(malformed(Issue::Header))}
    if u32le(b,16)!=0{return Err(unsupported(Unsupported::Compression))}
    let colors=u32le(b,32);
    let palette=if depth<=8{
        let max=1u32<<depth;
        if colors>max{return Err(malformed(Issue::Header))}
        if colors==0{max}else{colors}
    }else{if colors!=0{return Err(unsupported(Unsupported::Encoding))}0};
    let stride=(u64::from(w as u32)*u64::from(depth)).div_ceil(32)*4;
    let pixels=stride*u64::from(h);
    let and_mask=if icon{u64::from(w as u32).div_ceil(32)*4*u64::from(h)}else{0};
    let required=40+u64::from(palette)*4+pixels+and_mask;
    if required>b.len() as u64{return Err(malformed(Issue::Extent))}
    Ok(Image{encoding:Encoding::Dib,width:w as u32,height:h,bits_per_pixel:depth,top_down:signed_h<0})
}
fn group(b:&[u8])->Result<Vec<GroupEntry>,Error>{
    if b.len()<6{return Err(malformed(Issue::Length))}
    if u16le(b,0)!=0||u16le(b,2)!=1{return Err(malformed(Issue::Header))}
    let n=usize::from(u16le(b,4));
    if n==0{return Err(malformed(Issue::GroupEntry))}
    if n>MAX_GROUP_IMAGES{return Err(unsupported(Unsupported::GroupBudget))}
    if b.len()!=6+n*14{return Err(malformed(Issue::Length))}
    let dim=|n:u8|if n==0{256}else{u16::from(n)};
    let mut out=Vec::with_capacity(n);
    for r in b[6..].chunks_exact(14){
        let size=u32le(r,8);let id=u16le(r,12);
        if r[3]!=0||size==0||id==0{return Err(malformed(Issue::GroupEntry))}
        out.push(GroupEntry{width:dim(r[0]),height:dim(r[1]),planes:u16le(r,4),bits_per_pixel:u16le(r,6),declared_size:size,image_id:id});
    }
    Ok(out)
}
pub fn decode(resource:&res::Resource,b:&[u8])->Result<Metadata,Error>{
    if b.len()>MAX_PAYLOAD{return Err(unsupported(Unsupported::PayloadBudget))}
    if b.len()!=resource.size as usize{return Err(malformed(Issue::Length))}
    match (&resource.resource_type,resource.kind){
        (res::Identifier::Id(14),res::Kind::GroupIcon)=>Ok(Metadata::Group(group(b)?)),
        (res::Identifier::Id(3),res::Kind::Icon)=>{
            let image=if b.starts_with(b"\x89PNG\r\n\x1a\n"){png(b)?}else{dib(b,true)?};
            Ok(Metadata::Image(image))
        },
        (res::Identifier::Id(2),res::Kind::Bitmap)=>Ok(Metadata::Image(dib(b,false)?)),
        _=>Err(malformed(Issue::Kind)),
    }
}
pub fn inspect<R:Read+Seek>(s:&mut ReadSession<R>)->io::Result<Report>{
    let resources=match res::inspect(s)?{res::Report::Checked(r)=>r,other=>return Ok(Report::Inventory(other))};
    let selected:Vec<_>=resources.into_iter().filter(|r|matches!(r.kind,res::Kind::Bitmap|res::Kind::Icon|res::Kind::GroupIcon)).collect();
    let mut total=0usize;
    for r in &selected{
        if r.size as usize>MAX_PAYLOAD{return Ok(Report::Unsupported(Unsupported::PayloadBudget))}
        match total.checked_add(r.size as usize){Some(n) if n<=MAX_TOTAL=>total=n,_=>return Ok(Report::Unsupported(Unsupported::TotalBudget))}
    }
    let mut out=Vec::with_capacity(selected.len());
    for r in selected{
        s.cancellation.check()?;
        let b=s.read_window(r.file_offset,r.size as usize)?.bytes;
        out.push(Entry{metadata:decode(&r,&b),resource:r});
    }
    s.cancellation.check()?;Ok(Report::Checked(out))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn resource(id:u16,kind:res::Kind,b:&[u8])->res::Resource{
        res::Resource{resource_type:res::Identifier::Id(id),name:res::Identifier::Id(1),language:res::Identifier::Id(1046),
            kind,data_rva:0x1000,file_offset:0x200,size:b.len() as u32,code_page:0}
    }
    fn p16(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
    fn p32(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
    fn png_header()->Vec<u8>{
        let mut b=vec![0;33];b[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        b[8..12].copy_from_slice(&13u32.to_be_bytes());b[12..16].copy_from_slice(b"IHDR");
        b[16..20].copy_from_slice(&256u32.to_be_bytes());b[20..24].copy_from_slice(&128u32.to_be_bytes());b[24]=8;b[25]=6;b
    }
    fn dib_fixture(icon:bool)->Vec<u8>{
        let mut b=vec![0;if icon{64}else{56}];p32(&mut b,0,40);p32(&mut b,4,2);
        p32(&mut b,8,if icon{4}else{2});p16(&mut b,12,1);p16(&mut b,14,32);b
    }
    #[test]fn png_metadata_only(){
        let b=png_header();assert_eq!(decode(&resource(3,res::Kind::Icon,&b),&b),Ok(Metadata::Image(Image{encoding:Encoding::PngHeader,width:256,height:128,bits_per_pixel:32,top_down:true})));
    }
    #[test]fn png_rejects_dimensions_and_color_depth(){
        let mut b=png_header();b[16..20].fill(0);
        assert_eq!(decode(&resource(3,res::Kind::Icon,&b),&b),Err(malformed(Issue::Dimensions)));
        let mut b=png_header();b[24]=4;
        assert_eq!(decode(&resource(3,res::Kind::Icon,&b),&b),Err(malformed(Issue::Header)));
    }
    #[test]fn icon_dib_height_includes_mask(){
        let b=dib_fixture(true);let r=resource(3,res::Kind::Icon,&b);
        let Metadata::Image(i)=decode(&r,&b).unwrap()else{panic!("image")};
        assert_eq!((i.width,i.height,i.bits_per_pixel),(2,2,32));
        let short=&b[..63];assert_eq!(decode(&resource(3,res::Kind::Icon,short),short),Err(malformed(Issue::Extent)));
    }
    #[test]fn bitmap_top_down_and_compression(){
        let mut b=dib_fixture(false);p32(&mut b,8,(-2i32) as u32);
        let Metadata::Image(i)=decode(&resource(2,res::Kind::Bitmap,&b),&b).unwrap()else{panic!("bitmap")};assert!(i.top_down);
        p32(&mut b,16,1);assert_eq!(decode(&resource(2,res::Kind::Bitmap,&b),&b),Err(unsupported(Unsupported::Compression)));
    }
    #[test]fn group_keeps_child_id_and_dimensions(){
        let mut b=vec![0;20];p16(&mut b,2,1);p16(&mut b,4,1);b[7]=32;p16(&mut b,10,1);p16(&mut b,12,32);p32(&mut b,14,64);p16(&mut b,18,7);
        let Metadata::Group(g)=decode(&resource(14,res::Kind::GroupIcon,&b),&b).unwrap()else{panic!("group")};
        assert_eq!(g[0],GroupEntry{width:256,height:32,planes:1,bits_per_pixel:32,declared_size:64,image_id:7});
    }
    #[test]fn group_count_and_length_bounded(){
        let mut b=vec![0;6];p16(&mut b,2,1);p16(&mut b,4,257);
        assert_eq!(decode(&resource(14,res::Kind::GroupIcon,&b),&b),Err(unsupported(Unsupported::GroupBudget)));
        p16(&mut b,4,1);assert_eq!(decode(&resource(14,res::Kind::GroupIcon,&b),&b),Err(malformed(Issue::Length)));
    }
    #[test]fn wrong_kind_and_size_fail_closed(){
        let b=png_header();assert_eq!(decode(&resource(2,res::Kind::Icon,&b),&b),Err(malformed(Issue::Kind)));
        let mut r=resource(3,res::Kind::Icon,&b);r.size+=1;assert_eq!(decode(&r,&b),Err(malformed(Issue::Length)));
    }
}
