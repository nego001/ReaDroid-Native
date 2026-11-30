//! NDOP v1: bounded little-endian operand projection transport.
//! Header: magic[4], version:u8, arch:u8, stop:u8, reserved:u8,
//! consumed:u32, row_count:u32. Row: address:u64, offset:u16,
//! length:u8, projection:u8 (0 explicit,1 unknown,2 not projected),
//! count:u8, reserved:u8. Each operand: tag:u8, payload_len:u8, payload.
//! All enum codes are explicit. No native struct layout or Debug strings.
use crate::{instruction_operands as o,instruction_route as route,x86_decode as x,a32_decode as a,thumb_decode as t,aarch64_decode as z};
pub const VERSION:u8=1;
pub const MAX_INPUT:usize=4096;
pub const MAX_OUTPUT:usize=1024*1024;
pub const MAX_OPERANDS:usize=8;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Length,Decode(route::DecodeError),Invariant}
fn u16v(b:&mut Vec<u8>,v:u16){b.extend_from_slice(&v.to_le_bytes());}
fn u32v(b:&mut Vec<u8>,v:u32){b.extend_from_slice(&v.to_le_bytes());}
fn u64v(b:&mut Vec<u8>,v:u64){b.extend_from_slice(&v.to_le_bytes());}
fn target(b:&mut Vec<u8>,v:o::Target){match v{o::Target::Address(n)=>{b.push(0);u64v(b,n)},o::Target::Overflow=>{b.push(1);u64v(b,0)}}}
fn arm64(b:&mut Vec<u8>,r:z::Register){match r{
    z::Register::General{wide,index}=>b.extend([0,wide as u8,index]),
    z::Register::StackPointer{wide}=>b.extend([1,wide as u8,31]),
    z::Register::Zero{wide}=>b.extend([2,wide as u8,31]),
}}
fn mask(b:&mut Vec<u8>,m:x::WriteMask){match m{x::WriteMask::None=>b.extend([0,0]),x::WriteMask::Merge(n)=>b.extend([1,n]),x::WriteMask::Zero(n)=>b.extend([2,n])}}
fn segment(s:Option<x::Segment>)->u8{match s{None=>0,Some(x::Segment::Es)=>1,Some(x::Segment::Cs)=>2,Some(x::Segment::Ss)=>3,Some(x::Segment::Ds)=>4,Some(x::Segment::Fs)=>5,Some(x::Segment::Gs)=>6}}
fn memory(b:&mut Vec<u8>,m:x::Memory){
    match m.base{x::Base::None=>b.extend([0,0]),x::Base::Register(n)=>b.extend([1,n]),x::Base::Rip=>b.extend([2,0]),x::Base::Eip=>b.extend([3,0])}
    b.extend([m.index.unwrap_or(255),m.scale]);b.extend_from_slice(&m.displacement.to_le_bytes());
    match m.rip_target{None=>{b.push(0);u64v(b,0)},Some(x::Target::Address(n))=>{b.push(1);u64v(b,n)},Some(x::Target::Overflow)=>{b.push(2);u64v(b,0)}}
}
fn ashift(b:&mut Vec<u8>,s:a::Shift){match s{a::Shift::Lsl(n)=>b.extend([0,n]),a::Shift::Lsr(n)=>b.extend([1,n]),a::Shift::Asr(n)=>b.extend([2,n]),a::Shift::Ror(n)=>b.extend([3,n]),a::Shift::Rrx=>b.extend([4,0])}}
fn ask(s:a::ShiftKind)->u8{match s{a::ShiftKind::Lsl=>0,a::ShiftKind::Lsr=>1,a::ShiftKind::Asr=>2,a::ShiftKind::Ror=>3}}
fn zsk(s:z::Shift)->u8{match s{z::Shift::Lsl=>0,z::Shift::Lsr=>1,z::Shift::Asr=>2,z::Shift::Ror=>3}}
fn tsk(s:t::ShiftKind)->u8{match s{t::ShiftKind::Lsl=>0,t::ShiftKind::Lsr=>1,t::ShiftKind::Asr=>2}}
fn index(s:o::IndexMode)->u8{match s{o::IndexMode::Offset=>0,o::IndexMode::PreWriteback=>1,o::IndexMode::PostWriteback=>2}}
fn control(s:x::VectorFpControl)->u8{match s{x::VectorFpControl::Default=>0,x::VectorFpControl::Sae=>1,x::VectorFpControl::NearestSae=>2,x::VectorFpControl::DownSae=>3,x::VectorFpControl::UpSae=>4,x::VectorFpControl::ZeroSae=>5}}
fn operand(out:&mut Vec<u8>,v:o::Operand)->Result<(),Error>{
    use o::Operand::*;
    let mut b=Vec::with_capacity(32);
    let tag=match v{
        Register(o::Register::X86{index,bits,high_byte})=>{b.extend([index,bits,high_byte as u8]);1},
        Register(o::Register::Arm32(n))=>{b.push(n);2},
        Register(o::Register::Arm64(r))=>{arm64(&mut b,r);3},
        Immediate{value,raw,encoded_bits,shift}=>{u64v(&mut b,value);u64v(&mut b,raw);b.extend([encoded_bits,shift]);4},
        X86Memory{address,address_bits,operand_bits,segment:s}=>{memory(&mut b,address);b.extend([address_bits,operand_bits,segment(s)]);5},
        Target(v)=>{target(&mut b,v);6},
        Arm32Shifted{register,shift}=>{b.push(register);ashift(&mut b,shift);7},
        Arm32RegisterShifted{register,shift,amount_register}=>{b.extend([register,ask(shift),amount_register]);8},
        Arm32Memory{base,offset,bits,index:i}=>{
            b.extend([base,bits,index(i)]);
            match offset{o::Arm32Offset::Immediate(n)=>{b.push(0);b.extend_from_slice(&n.to_le_bytes())},o::Arm32Offset::Register{register,add,shift}=>{b.extend([1,register,add as u8]);ashift(&mut b,shift)}}
            9
        },
        Arm64Memory{base,displacement,bits,scaled,pair}=>{arm64(&mut b,base);b.extend_from_slice(&displacement.to_le_bytes());b.extend([bits,scaled as u8,pair as u8]);10},
        RegisterList{mask:m}=>{u16v(&mut b,m);11},
        Arm64Shifted{register,shift,amount}=>{arm64(&mut b,register);b.extend([zsk(shift),amount]);12},
        ThumbShifted{register,shift,amount}=>{b.extend([register,tsk(shift),amount]);13},
        LiteralMemory{target:v,bits}=>{target(&mut b,v);b.push(bits);14},
        X86Vector{index,bits,mask:m}=>{b.push(index);u16v(&mut b,bits);mask(&mut b,m);15},
        X86VectorMemory{address,address_bits,bits,segment:s,mask:m,broadcast}=>{
            memory(&mut b,address);b.push(address_bits);u16v(&mut b,bits);b.push(segment(s));mask(&mut b,m);b.push(broadcast as u8);16
        },
        Arm64Fp{index,bits}=>{b.extend([index,bits]);17},
        Arm64Vector{index,bits,element_bits}=>{b.extend([index,bits,element_bits]);18},
        X86VectorControl(c)=>{b.push(control(c));19},
    };
    out.extend([tag,u8::try_from(b.len()).map_err(|_|Error::Invariant)?]);out.extend(b);
    Ok(())
}
fn arch(a:route::Architecture)->u8{match a{route::Architecture::X86=>1,route::Architecture::X64=>2,route::Architecture::A32=>3,route::Architecture::Thumb=>4,route::Architecture::A64=>5}}
pub fn encode(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Vec<u8>,Error>{
    if input.is_empty()||input.len()>MAX_INPUT{return Err(Error::Length)}
    let page=o::decode(architecture,pc,input).map_err(Error::Decode)?;
    let stop=match page.stop{o::Stop::Complete=>0,o::Stop::Unsupported=>1,o::Stop::Truncated=>2};
    if page.consumed>input.len()||page.rows.len()>page.consumed||(stop==0)!=(page.consumed==input.len()){return Err(Error::Invariant)}
    let mut out=b"NDOP".to_vec();out.extend([VERSION,arch(architecture),stop,0]);
    u32v(&mut out,page.consumed as u32);u32v(&mut out,page.rows.len() as u32);
    let mut offset=0usize;
    for row in page.rows{
        if row.offset!=offset||pc.checked_add(offset as u64)!=Some(row.address)||!(1..=15).contains(&row.length){return Err(Error::Invariant)}
        offset=offset.checked_add(row.length).ok_or(Error::Invariant)?;
        if offset>page.consumed{return Err(Error::Invariant)}
        let (state,values)=match row.operands{o::Projection::Explicit(v)=>(0,v),o::Projection::Unknown=>(1,vec![]),o::Projection::NotProjected=>(2,vec![])};
        if values.len()>MAX_OPERANDS{return Err(Error::Invariant)}
        u64v(&mut out,row.address);u16v(&mut out,row.offset as u16);out.extend([row.length as u8,state,values.len() as u8,0]);
        for v in values{operand(&mut out,v)?;}
        if out.len()>MAX_OUTPUT{return Err(Error::Invariant)}
    }
    if offset!=page.consumed{return Err(Error::Invariant)}
    Ok(out)
}
