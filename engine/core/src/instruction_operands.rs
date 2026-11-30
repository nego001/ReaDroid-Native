//! Typed, read-only explicit operand projection, v1 subset.
//! No evaluation, implicit-operand claims, memory access or assembly rendering.
use crate::{instruction_route as route,x86_decode as x,a32_decode as a,thumb_decode as t,aarch64_decode as z};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Register {
    X86{index:u8,bits:u8,high_byte:bool},
    Arm32(u8),
    Arm64(z::Register),
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Operand {
    Register(Register),
    Immediate{value:u64,raw:u64,encoded_bits:u8,shift:u8},
    X86Memory{address:x::Memory,address_bits:u8,operand_bits:u8,segment:Option<x::Segment>},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Projection {
    Explicit(Vec<Operand>),
    Unknown,
    NotProjected,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Row { pub address:u64,pub offset:usize,pub length:usize,pub operands:Projection }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stop { Complete, Unsupported, Truncated }
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Page { pub architecture:route::Architecture,pub consumed:usize,pub stop:Stop,pub rows:Vec<Row> }
fn reg(r:Register)->Operand{Operand::Register(r)}
fn xr(index:u8,bits:u8)->Operand{reg(Register::X86{index,bits,high_byte:false})}
fn ar(index:u8)->Operand{reg(Register::Arm32(index))}
fn imm(value:u64,raw:u64,encoded_bits:u8,shift:u8)->Operand{Operand::Immediate{value,raw,encoded_bits,shift}}
fn xi(v:x::Immediate)->Operand{imm(v.value,v.raw,v.encoded_bits,0)}
fn xo(i:&x::Instruction,o:x::Operand,bits:u8)->Operand{
    match o{
        x::Operand::Register(index)=>xr(index,bits),
        x::Operand::HighByte(index)=>reg(Register::X86{index,bits:8,high_byte:true}),
        x::Operand::Memory(address)=>Operand::X86Memory{address,address_bits:i.address_width,operand_bits:bits,segment:i.segment_override},
    }
}
fn x86(i:&x::Instruction)->Projection{
    use x::Op::*;
    let v=match i.op{
        Nop|Return|Breakpoint|Pause=>vec![],
        MoveImmediate{register,width,value}=>vec![xr(register,width),imm(value,value,width,0)],
        PushPop{register,width,..}=>vec![xr(register,width)],
        Binary{width,destination,source,..}=>vec![xo(i,destination,width),xo(i,source,width)],
        BinaryImmediate{width,operand,immediate,..}=>vec![xo(i,operand,width),xi(immediate)],
        Unary{width,operand,..}=>vec![xo(i,operand,width)],
        ExtendMove{destination_width,source_width,destination,source,..}=>vec![xr(destination,destination_width),xo(i,source,source_width)],
        Multiply{width,destination,source}=>vec![xr(destination,width),xo(i,source,width)],
        MultiplyImmediate{width,destination,source,immediate}=>vec![xr(destination,width),xo(i,source,width),xi(immediate)],
        ConditionalMove{width,destination,source,..}=>vec![xr(destination,width),xo(i,source,width)],
        SetCondition{destination,..}=>vec![xo(i,destination,8)],
        _=>return Projection::NotProjected,
    };Projection::Explicit(v)
}
fn arm(i:a::Instruction)->Projection{
    use a::Op::*;
    let v=match i.op{
        Unknown=>return Projection::Unknown,
        Nop=>vec![],
        DataImmediate{destination,source,imm8,rotate,value,..}=>{
            // Rotation is kept distinct from a left shift; raw is imm8:rotate field.
            let mut v=Vec::new();
            v.extend(destination.map(ar));v.extend(source.map(ar));
            v.push(imm(u64::from(value),(u64::from(rotate/2)<<8)|u64::from(imm8),12,0));v
        },
        Exchange{register,..}=>vec![ar(register)],
        _=>return Projection::NotProjected,
    };Projection::Explicit(v)
}
fn thumb(i:t::Instruction)->Projection{
    use t::Op::*;
    let v=match i.op{
        Unknown=>return Projection::Unknown,
        Nop=>vec![],
        Immediate{register,value,..}=>vec![ar(register),imm(u64::from(value),u64::from(value),8,0)],
        WideMove{destination,value,..}=>vec![ar(destination),imm(u64::from(value),u64::from(value),16,0)],
        WideAddSub{destination,source,value,..}=>vec![ar(destination),ar(source),imm(u64::from(value),u64::from(value),12,0)],
        HighRegister{destination,source,..}=>vec![ar(destination),ar(source)],
        Exchange{register,..}=>vec![ar(register)],
        _=>return Projection::NotProjected,
    };Projection::Explicit(v)
}
fn a64(i:z::Instruction)->Projection{
    use z::Op::*;
    let v=match i.op{
        Unknown=>return Projection::Unknown,
        Nop=>vec![],
        AddSubImmediate{immediate,shift,..}=>{
            let Some((d,s))=i.op.arithmetic_registers() else{return Projection::NotProjected};
            vec![reg(Register::Arm64(d)),reg(Register::Arm64(s)),
                imm(u64::from(immediate)<<shift,u64::from(immediate),12,shift)]
        },
        _=>return Projection::NotProjected,
    };Projection::Explicit(v)
}
/// Consumed length and stopping reason come from the routed decoder.
/// Projection never guesses at a missing opcode or treats Unknown as operandless.
pub fn decode(architecture:route::Architecture,pc:u64,bytes:&[u8])->Result<Page,route::DecodeError>{
    let p=route::decode(architecture,pc,bytes)?;
    let mut rows=Vec::new();let mut offset=0;
    let mut append=|address:u64,length:usize,operands:Projection|{
        rows.push(Row{address,offset,length,operands});offset+=length;
    };
    let stop=match p{
        route::Page::X86(p)|route::Page::X64(p)=>{
            for i in p.instructions{append(i.address,i.bytes.len(),x86(&i));}
            match p.stop{x::Stop::Complete=>Stop::Complete,x::Stop::Unsupported{..}=>Stop::Unsupported,x::Stop::Truncated{..}=>Stop::Truncated}
        },
        route::Page::A32(p)=>{for i in p{append(u64::from(i.address),4,arm(i));}Stop::Complete},
        route::Page::Thumb(p)=>{for i in p{append(u64::from(i.address),usize::from(i.width()),thumb(i));}Stop::Complete},
        route::Page::A64(p)=>{for i in p{append(i.address,4,a64(i));}Stop::Complete},
    };
    Ok(Page{architecture,consumed:offset,stop,rows})
}
