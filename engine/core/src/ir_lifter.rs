//! Static instruction-local GPR lifting. No execution, cross-row state,
//! inferred Thumb IT entry, memory effects, flag formulas or control-flow IR.
use crate::{ir::{self,Arena,Op,Type,Width,ValueId,Binary},instruction_route::{self as route,Architecture as A},
    x86_decode as x,a32_decode as a,aarch64_decode as z,thumb_decode as t,
    register_access,register_alias::{self,Storage,Slice}};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Coverage { GprOnly, NoEffect, Opaque }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stop { Complete, Unsupported, Truncated }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error { Decode(route::DecodeError), Thumb(t::ContextError), Ir(ir::Error), Register }
impl From<ir::Error> for Error{fn from(e:ir::Error)->Self{Self::Ir(e)}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Write { pub slice:Slice,pub value:ValueId }
#[derive(Debug)]
pub struct Row {
    pub address:u64,pub length:usize,pub coverage:Coverage,
    pub arena:Arena,pub inputs:Vec<Slice>,pub write:Option<Write>,
}
#[derive(Debug)]
pub struct Page {pub architecture:A,pub consumed:usize,pub stop:Stop,pub rows:Vec<Row>,pub thumb_exit:Option<t::Context>}
impl Row{
    fn new(address:u64,length:usize)->Result<Self,Error>{
        Ok(Self{address,length,coverage:Coverage::Opaque,arena:Arena::new(8)?,inputs:Vec::new(),write:None})
    }
    fn node(&mut self,op:Op)->Result<ValueId,Error>{Ok(self.arena.append(op,Some(self.address))?)}
    fn read(&mut self,s:Slice)->Result<ValueId,Error>{
        let slot=if let Some(i)=self.inputs.iter().position(|v|*v==s){i}else{self.inputs.push(s);self.inputs.len()-1};
        self.node(Op::Input{slot:slot as u32,ty:Type::Bits(Width::new(s.mask.count_ones() as u16)?)})
    }
    fn constant(&mut self,bits:u8,v:u64)->Result<ValueId,Error>{
        let width=Width::new(u16::from(bits))?;
        self.node(Op::Constant{width,little_endian:v.to_le_bytes()[..usize::from(bits)/8].to_vec()})
    }
    fn binary(&mut self,op:Binary,left:ValueId,right:ValueId)->Result<ValueId,Error>{
        self.node(Op::Binary{op,left,right})
    }
    fn finish(&mut self,slice:Slice,value:ValueId)->Result<(),Error>{
        if self.arena.get(value)?.ty!=Type::Bits(Width::new(slice.mask.count_ones() as u16)?){return Err(Error::Register)}
        self.write=Some(Write{slice,value});self.coverage=Coverage::GprOnly;Ok(())
    }
}
fn normalized(arch:A,reg:register_access::Register,write:bool)->Result<Slice,Error>{
    register_alias::normalize(arch,reg,write).map_err(|_|Error::Register)
}
fn xs(arch:A,o:x::Operand,bits:u8,write:bool)->Result<Slice,Error>{
    let (index,high_byte)=match o{x::Operand::Register(i)=>(i,false),x::Operand::HighByte(i)=>(i,true),_=>return Err(Error::Register)};
    normalized(arch,register_access::Register::X86{index,bits,high_byte},write)
}
fn as32(arch:A,index:u8,write:bool)->Result<Slice,Error>{normalized(arch,register_access::Register::Arm32(index),write)}
fn zs(index:u8,wide:bool,stack:bool,write:bool)->Result<Slice,Error>{
    normalized(A::A64,register_access::Register::Arm64{index,bits:if wide{64}else{32},stack},write)
}
fn xreg(o:x::Operand)->bool{matches!(o,x::Operand::Register(_)|x::Operand::HighByte(_))}
fn xrow(arch:A,i:x::Instruction)->Result<Row,Error>{
    let mut r=Row::new(i.address,i.bytes.len())?;
    if i.locked{return Ok(r)}
    match i.op{
        x::Op::Nop=>r.coverage=Coverage::NoEffect,
        x::Op::MoveImmediate{register,width,value}=>{
            let d=xs(arch,x::Operand::Register(register),width,true)?;
            let v=r.constant(width,value)?;r.finish(d,v)?;
        },
        x::Op::BinaryImmediate{kind:x::BinaryKind::Mov,width,operand,immediate} if xreg(operand)=>{
            let d=xs(arch,operand,width,true)?;
            let v=r.constant(width,immediate.value)?;r.finish(d,v)?;
        },
        x::Op::Binary{kind:x::BinaryKind::Mov,width,destination,source} if xreg(destination)&&xreg(source)=>{
            let d=xs(arch,destination,width,true)?;let v=r.read(xs(arch,source,width,false)?)?;r.finish(d,v)?;
        },
        _=>{}
    }Ok(r)
}
fn arm_binary(kind:a::DataKind)->Option<Binary>{
    match kind{a::DataKind::Add=>Some(Binary::Add),a::DataKind::Sub=>Some(Binary::Sub),
        a::DataKind::And=>Some(Binary::And),a::DataKind::Orr=>Some(Binary::Or),a::DataKind::Eor=>Some(Binary::Xor),_=>None}
}
fn arow(i:a::Instruction)->Result<Row,Error>{
    let mut r=Row::new(u64::from(i.address),4)?;
    if i.condition!=14{return Ok(r)}
    match i.op{
        a::Op::Nop=>r.coverage=Coverage::NoEffect,
        a::Op::DataImmediate{kind:a::DataKind::Mov,set_flags:false,destination:Some(d),value,..}=>{
            let v=r.constant(32,u64::from(value))?;r.finish(as32(A::A32,d,true)?,v)?;
        },
        a::Op::DataImmediate{kind,set_flags:false,destination:Some(d),source:Some(s),value,..}=>{
            if let Some(op)=arm_binary(kind){let l=r.read(as32(A::A32,s,false)?)?;
                let q=r.constant(32,u64::from(value))?;let v=r.binary(op,l,q)?;r.finish(as32(A::A32,d,true)?,v)?;}
        },
        _=>{}
    }Ok(r)
}
fn zrow(i:z::Instruction)->Result<Row,Error>{
    let mut r=Row::new(i.address,4)?;
    match i.op{
        z::Op::Nop=>r.coverage=Coverage::NoEffect,
        z::Op::WideMove{kind,wide,register,immediate,shift} if register<31&&kind!=z::WideKind::Movk=>{
            let bits=if wide{64}else{32};let raw=u64::from(immediate)<<shift;
            let v=r.constant(bits,if kind==z::WideKind::Movn{!raw}else{raw})?;
            r.finish(zs(register,wide,false,true)?,v)?;
        },
        z::Op::AddSubImmediate{wide,subtract,set_flags:false,destination,source,immediate,shift}=>{
            let l=r.read(zs(source,wide,source==31,false)?)?;
            let q=r.constant(if wide{64}else{32},u64::from(immediate)<<shift)?;
            let v=r.binary(if subtract{Binary::Sub}else{Binary::Add},l,q)?;
            r.finish(zs(destination,wide,destination==31,true)?,v)?;
        },
        _=>{}
    }Ok(r)
}
fn trow(i:t::Instruction,verified:bool,condition:Option<u8>)->Result<Row,Error>{
    let mut r=Row::new(u64::from(i.address),usize::from(i.width()))?;
    if !verified||condition.is_some(){return Ok(r)}
    match i.op{
        t::Op::Nop=>r.coverage=Coverage::NoEffect,
        t::Op::WideMove{top:false,destination,value}=>{
            let v=r.constant(32,u64::from(value))?;r.finish(as32(A::Thumb,destination,true)?,v)?;
        },
        t::Op::WideAddSub{subtract,destination,source,value}=>{
            let l=r.read(as32(A::Thumb,source,false)?)?;let q=r.constant(32,u64::from(value))?;
            let v=r.binary(if subtract{Binary::Sub}else{Binary::Add},l,q)?;
            r.finish(as32(A::Thumb,destination,true)?,v)?;
        },
        _=>{}
    }Ok(r)
}
/// Thumb context must originate at a caller-established instruction boundary.
/// None means all Thumb rows are opaque, not that IT is inactive.
pub fn lift(arch:A,pc:u64,bytes:&[u8],thumb_entry:Option<t::Context>)->Result<Page,Error>{
    let mut out=Page{architecture:arch,consumed:bytes.len(),stop:Stop::Complete,rows:Vec::new(),thumb_exit:None};
    if arch==A::Thumb{
        if let Some(entry)=thumb_entry{
            let address=u32::try_from(pc).map_err(|_|Error::Decode(route::DecodeError::AddressWidth))?;
            let (rows,exit)=t::decode_context(address,bytes,entry).map_err(Error::Thumb)?;
            for row in rows{out.rows.push(trow(row.instruction,true,row.it_condition)?);}
            out.thumb_exit=Some(exit);return Ok(out)
        }
    }
    match route::decode(arch,pc,bytes).map_err(Error::Decode)?{
        route::Page::X86(p)|route::Page::X64(p)=>{
            out.consumed=p.consumed;out.stop=match p.stop{x::Stop::Complete=>Stop::Complete,x::Stop::Unsupported{..}=>Stop::Unsupported,x::Stop::Truncated{..}=>Stop::Truncated};
            for i in p.instructions{out.rows.push(xrow(arch,i)?);}
        },
        route::Page::A32(p)=>for i in p{out.rows.push(arow(i)?);},
        route::Page::A64(p)=>for i in p{out.rows.push(zrow(i)?);},
        route::Page::Thumb(p)=>for i in p{out.rows.push(trow(i,false,None)?);},
    }Ok(out)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn constant(r:&Row)->Vec<u8>{match &r.arena.get(r.write.unwrap().value).unwrap().op{
        Op::Constant{little_endian,..}=>little_endian.clone(),_=>panic!("expected constant")}}
    #[test]fn x86_real_partial_writes(){
        let p=lift(A::X64,0x1000,&[0xb4,0x12,0x66,0xb8,0x34,0x12,0xb8,1,0,0,0],None).unwrap();
        assert_eq!(p.rows.len(),3);
        assert_eq!(p.rows[0].write.unwrap().slice.mask,0xff00);
        assert_eq!(p.rows[1].write.unwrap().slice.mask,0xffff);
        assert_eq!(p.rows[2].write.unwrap().slice.zeroed,0xffffffff00000000);
        assert_eq!(constant(&p.rows[0]),vec![0x12]);
    }
    #[test]fn x86_register_and_opaque(){
        let p=lift(A::X86,0,&[0x89,0xd8,0x01,0xd8,0x8b,0x03],None).unwrap();
        assert_eq!(p.rows[0].inputs[0].storage,Storage::X86(3));
        assert_eq!(p.rows[0].write.unwrap().slice.storage,Storage::X86(0));
        for r in &p.rows[1..]{assert_eq!(r.coverage,Coverage::Opaque);assert!(r.write.is_none());assert!(r.arena.nodes().is_empty());}
    }
    #[test]fn a32_predication_and_flags(){
        let bytes=[0x01,0x00,0xa0,0xe3,0x01,0x00,0xa0,0x03,0x01,0x00,0xb0,0xe3,0x02,0x00,0x80,0xe2];
        let p=lift(A::A32,0,&bytes,None).unwrap();
        assert_eq!(constant(&p.rows[0]),vec![1,0,0,0]);
        assert_eq!(p.rows[1].coverage,Coverage::Opaque);
        assert_eq!(p.rows[2].coverage,Coverage::Opaque);
        assert!(matches!(p.rows[3].arena.get(p.rows[3].write.unwrap().value).unwrap().op,Op::Binary{op:Binary::Add,..}));
    }
    #[test]fn a64_stack_and_zero_extension(){
        let words=[0x52800020u32,0x910007ff,0x71000400,0x12800000];
        let bytes:Vec<u8>=words.into_iter().flat_map(u32::to_le_bytes).collect();
        let p=lift(A::A64,0,&bytes,None).unwrap();
        assert_eq!(p.rows[0].write.unwrap().slice.zeroed,0xffffffff00000000);
        assert_eq!(p.rows[1].inputs[0].storage,Storage::Arm64Sp);
        assert_eq!(p.rows[1].write.unwrap().slice.storage,Storage::Arm64Sp);
        assert_eq!(p.rows[2].coverage,Coverage::Opaque);
        assert_eq!(constant(&p.rows[3]),vec![255;4]);
    }
    #[test]fn thumb_context_required(){
        let bytes=[0x40,0xf2,0x01,0x00];
        let p=lift(A::Thumb,0,&bytes,None).unwrap();assert_eq!(p.rows[0].coverage,Coverage::Opaque);
        let p=lift(A::Thumb,0,&bytes,Some(t::Context::outside(0))).unwrap();
        assert_eq!(constant(&p.rows[0]),vec![1,0,0,0]);assert_eq!(p.thumb_exit.unwrap().next_address(),4);
        let p=lift(A::Thumb,0,&[0x08,0xbf,0x40,0xf2,0x01,0x00],Some(t::Context::outside(0))).unwrap();
        assert_eq!(p.rows[1].coverage,Coverage::Opaque);
    }
    #[test]fn truncated_x86_retains_only_verified_prefix(){
        let p=lift(A::X64,0,&[0x90,0xb8,1],None).unwrap();
        assert_eq!(p.stop,Stop::Truncated);assert_eq!(p.consumed,1);assert_eq!(p.rows.len(),1);
    }
}
