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
    X86Vector{index:u8,bits:u16,mask:x::WriteMask},
    X86VectorMemory{address:x::Memory,address_bits:u8,bits:u16,segment:Option<x::Segment>,mask:x::WriteMask,broadcast:bool},
    Arm64Fp{index:u8,bits:u8},
    Arm64Vector{index:u8,bits:u8,element_bits:u8},
    X86VectorControl(x::VectorFpControl),
    Target(Target),
    Arm32Shifted{register:u8,shift:a::Shift},
    Arm32RegisterShifted{register:u8,shift:a::ShiftKind,amount_register:u8},
    Arm32Memory{base:u8,offset:Arm32Offset,bits:u8,index:IndexMode},
    Arm64Memory{base:z::Register,displacement:i32,bits:u8,scaled:bool,pair:bool},
    RegisterList{mask:u16},
    Arm64Shifted{register:z::Register,shift:z::Shift,amount:u8},
    ThumbShifted{register:u8,shift:t::ShiftKind,amount:u8},
    LiteralMemory{target:Target,bits:u8},
    Register(Register),
    Immediate{value:u64,raw:u64,encoded_bits:u8,shift:u8},
    X86Memory{address:x::Memory,address_bits:u8,operand_bits:u8,segment:Option<x::Segment>},
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Target { Address(u64), Overflow }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum IndexMode { Offset, PreWriteback, PostWriteback }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Arm32Offset { Immediate(i32), Register{register:u8,add:bool,shift:a::Shift} }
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
fn xt(v:x::Target)->Target{match v{x::Target::Address(n)=>Target::Address(n),x::Target::Overflow=>Target::Overflow}}
fn at(v:a::Target)->Target{match v{a::Target::Address(n)=>Target::Address(u64::from(n)),a::Target::Overflow=>Target::Overflow}}
fn tt(v:t::Target)->Target{match v{t::Target::Address(n)=>Target::Address(u64::from(n)),t::Target::Overflow=>Target::Overflow}}
fn zt(v:z::Target)->Target{match v{z::Target::Address(n)=>Target::Address(n),z::Target::Overflow=>Target::Overflow}}
fn zreg(index:u8,wide:bool,stack:bool)->z::Register{
    if index!=31{z::Register::General{wide,index}}else if stack{z::Register::StackPointer{wide}}else{z::Register::Zero{wide}}
}
fn zr(index:u8,wide:bool,stack:bool)->Operand{reg(Register::Arm64(zreg(index,wide,stack)))}
fn am(base:u8,offset:Arm32Offset,bits:u8,index:IndexMode)->Operand{Operand::Arm32Memory{base,offset,bits,index}}
fn ai(base:u8,displacement:i32,bits:u8,index:IndexMode)->Operand{am(base,Arm32Offset::Immediate(displacement),bits,index)}
fn tm_bits(kind:t::MemKind)->u8{match kind{t::MemKind::Word=>32,t::MemKind::Half|t::MemKind::SignedHalf=>16,t::MemKind::Byte|t::MemKind::SignedByte=>8}}
fn vb(width:x::VectorWidth)->u16{match width{x::VectorWidth::Bits128=>128,x::VectorWidth::Bits256=>256,x::VectorWidth::Bits512=>512}}
fn vr(index:u8,bits:u16,mask:x::WriteMask)->Operand{Operand::X86Vector{index,bits,mask}}
fn vmem(i:&x::Instruction,address:x::Memory,bits:u16,mask:x::WriteMask,broadcast:bool)->Operand{
    Operand::X86VectorMemory{address,address_bits:i.address_width,bits,segment:i.segment_override,mask,broadcast}
}
fn vo(i:&x::Instruction,o:x::VectorOperand,register_bits:u16,memory_bits:u16,mask:x::WriteMask,broadcast:bool)->Operand{
    match o{x::VectorOperand::Register(index)=>vr(index,register_bits,mask),x::VectorOperand::Memory(m)=>vmem(i,m,memory_bits,mask,broadcast)}
}
fn xmm(i:&x::Instruction,o:x::XmmOperand,memory_bits:u16)->Operand{
    match o{x::XmmOperand::Register(index)=>vr(index,128,x::WriteMask::None),x::XmmOperand::Memory(m)=>vmem(i,m,memory_bits,x::WriteMask::None,false)}
}
fn float_memory(format:x::FloatFormat,bits:u16)->u16{match format{x::FloatFormat::ScalarSingle=>32,x::FloatFormat::ScalarDouble=>64,_=>bits}}
fn vector_float(i:&x::Instruction,format:x::FloatFormat,width:x::VectorWidth,destination:x::VectorOperand,source1:Option<u8>,source2:x::VectorOperand,mask:x::WriteMask)->Vec<Operand>{
    let bits=vb(width);let mem=float_memory(format,bits);let none=x::WriteMask::None;
    let mut v=vec![vo(i,destination,bits,mem,mask,false)];
    v.extend(source1.map(|r|vr(r,bits,none)));v.push(vo(i,source2,bits,mem,none,false));v
}
fn vector_binary(i:&x::Instruction,width:x::VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:x::VectorOperand,mask:x::WriteMask,broadcast:bool)->Vec<Operand>{
    let bits=vb(width);let none=x::WriteMask::None;
    vec![vr(destination,bits,mask),vr(source1,bits,none),vo(i,source2,bits,if broadcast{u16::from(lane_bits)}else{bits},none,broadcast)]
}
fn fp(index:u8,format:z::FpFormat)->Operand{Operand::Arm64Fp{index,bits:match format{z::FpFormat::Single=>32,z::FpFormat::Double=>64}}}
fn av(index:u8,bits:u8,element_bits:u8)->Operand{Operand::Arm64Vector{index,bits,element_bits}}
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
        Branch{target,..}=>vec![Operand::Target(xt(target))],
        Sse{format,destination,source,..}=>vec![xmm(i,destination,float_memory(format,128)),xmm(i,source,float_memory(format,128))],
        PackedInteger{destination,source,..}|ExtendedPacked{destination,source,..}=>vec![xmm(i,destination,128),xmm(i,source,128)],
        HorizontalFloat{format,destination,source,..}=>vec![xmm(i,destination,float_memory(format,128)),xmm(i,source,float_memory(format,128))],
        AvxFloat{format,width,destination,source1,source2,..}=>vector_float(i,format,width,destination,source1,source2,x::WriteMask::None),
        EvexFloat{format,width,destination,source1,source2,mask,..}=>vector_float(i,format,width,destination,source1,source2,mask),
        EvexInteger{lane_bits,destination,source1,source2,mask,broadcast,..}=>vector_binary(i,x::VectorWidth::Bits512,lane_bits,destination,source1,source2,mask,broadcast),
        VectorLogical{width,lane_bits,destination,source1,source2,mask,broadcast,..}=>vector_binary(i,width,lane_bits,destination,source1,source2,mask,broadcast),
        VectorArithmetic{width,lane_bits,destination,source1,source2,mask,broadcast,control,..}=>{
            let mut v=vector_binary(i,width,lane_bits,destination,source1,source2,mask,broadcast);
            if control!=x::VectorFpControl::Default{v.push(Operand::X86VectorControl(control));}v
        },
        VectorFpConvert{widening:_,scalar:false,destination_width,source_width,destination,source1:None,source2:x::VectorOperand::Register(source),mask,control,broadcast:false,..}=>{
            let mut v=vec![vr(destination,vb(destination_width),mask),vr(source,vb(source_width),x::WriteMask::None)];
            if control!=x::VectorFpControl::Default{v.push(Operand::X86VectorControl(control));}v
        },
        AvxZero{..}|Fence{..}=>vec![],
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
        Branch{target,..}=>vec![Operand::Target(at(target))],
        DataRegister{destination,source,operand,shift,..}=>{
            let mut v=Vec::new();v.extend(destination.map(ar));v.extend(source.map(ar));
            v.push(Operand::Arm32Shifted{register:operand,shift});v
        },
        DataRegisterShift{destination,source,operand,shift,amount_register,..}=>{
            let mut v=Vec::new();v.extend(destination.map(ar));v.extend(source.map(ar));
            v.push(Operand::Arm32RegisterShifted{register:operand,shift,amount_register});v
        },
        Multiply{destination,left,right,accumulator,..}=>{
            let mut v=vec![ar(destination),ar(left),ar(right)];v.extend(accumulator.map(ar));v
        },
        LongMultiply{high,low,left,right,..}=>vec![ar(low),ar(high),ar(left),ar(right)],
        MemoryImmediate{byte,base,register,displacement,..}=>vec![ar(register),ai(base,displacement,if byte{8}else{32},IndexMode::Offset)],
        MemoryWriteback{byte,base,register,pre,displacement,..}=>vec![ar(register),ai(base,displacement,if byte{8}else{32},if pre{IndexMode::PreWriteback}else{IndexMode::PostWriteback})],
        MemoryRegister{byte,base,register,offset,add,shift,..}=>vec![ar(register),am(base,Arm32Offset::Register{register:offset,add,shift},if byte{8}else{32},IndexMode::Offset)],
        ExtraMemory{kind,base,register,offset,..}=>{
            let offset=match offset{a::ExtraOffset::Immediate(n)=>Arm32Offset::Immediate(i32::from(n)),a::ExtraOffset::Register{register,add}=>Arm32Offset::Register{register,add,shift:a::Shift::Lsl(0)}};
            vec![ar(register),am(base,offset,if kind==a::ExtraKind::SignedByte{8}else{16},IndexMode::Offset)]
        },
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
        Branch{target,..}=>vec![Operand::Target(tt(target))],
        LiteralLoad{register,target}=>vec![ar(register),Operand::LiteralMemory{target:tt(target),bits:32}],
        ShiftImmediate{kind,amount,destination,source}=>vec![ar(destination),Operand::ThumbShifted{register:source,shift:kind,amount}],
        AddSub{destination,source,operand,..}=>vec![ar(destination),ar(source),match operand{t::Operand::Register(n)=>ar(n),t::Operand::Immediate(n)=>imm(u64::from(n),u64::from(n),3,0)}],
        Alu{kind:t::AluKind::Rsb,rdn,source}=>vec![ar(rdn),ar(source),imm(0,0,0,0)],
        Alu{rdn,source,..}=>vec![ar(rdn),ar(source)],
        MemoryImmediate{kind,base,register,displacement,..}=>vec![ar(register),ai(base,i32::from(displacement),tm_bits(kind),IndexMode::Offset)],
        MemoryWord{base,register,displacement,..}=>vec![ar(register),ai(base,i32::from(displacement),32,IndexMode::Offset)],
        MemoryRegister{kind,base,register,offset,..}=>vec![ar(register),am(base,Arm32Offset::Register{register:offset,add:true,shift:a::Shift::Lsl(0)},tm_bits(kind),IndexMode::Offset)],
        StackList{list,..}=>vec![Operand::RegisterList{mask:list}],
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
        Branch{target,..}|Conditional{target,..}=>vec![Operand::Target(zt(target))],
        CompareBranch{wide,register,target,..}=>vec![zr(register,wide,false),Operand::Target(zt(target))],
        TestBranch{register,bit,target,..}=>vec![zr(register,bit>=32,false),imm(u64::from(bit),u64::from(bit),6,0),Operand::Target(zt(target))],
        RegisterBranch{register,..}|Return{register}=>vec![zr(register,true,false)],
        PcAddress{register,target,..}=>vec![zr(register,true,false),Operand::Target(zt(target))],
        WideMove{wide,register,immediate,shift,..}=>vec![zr(register,wide,false),imm(u64::from(immediate)<<shift,u64::from(immediate),16,shift)],
        AddSubRegister{wide,destination,left,right,shift,amount,..}=>vec![zr(destination,wide,false),zr(left,wide,false),Operand::Arm64Shifted{register:zreg(right,wide,false),shift,amount}],
        LogicalRegister{wide,destination,left,right,shift,amount,..}=>vec![zr(destination,wide,false),zr(left,wide,false),Operand::Arm64Shifted{register:zreg(right,wide,false),shift,amount}],
        MultiplyAdd{wide,destination,left,right,accumulator,..}=>vec![zr(destination,wide,false),zr(left,wide,false),zr(right,wide,false),zr(accumulator,wide,false)],
        Divide{wide,destination,left,right,..}=>vec![zr(destination,wide,false),zr(left,wide,false),zr(right,wide,false)],
        VariableShift{wide,destination,source,amount_register,..}=>vec![zr(destination,wide,false),zr(source,wide,false),zr(amount_register,wide,false)],
        LiteralLoad{width,signed,register,target}=>vec![zr(register,width==8||signed,false),Operand::LiteralMemory{target:zt(target),bits:width*8}],
        MemoryImmediate{width,scaled,base,register,displacement,..}=>vec![zr(register,width==8,false),Operand::Arm64Memory{base:zreg(base,true,true),displacement,bits:width*8,scaled,pair:false}],
        MemoryPair{width,base,first,second,displacement,..}=>vec![zr(first,width==8,false),zr(second,width==8,false),Operand::Arm64Memory{base:zreg(base,true,true),displacement,bits:width*8,scaled:true,pair:true}],
        FpBinary{format,destination,left,right,..}=>vec![fp(destination,format),fp(left,format),fp(right,format)],
        FpUnary{format,destination,source,..}=>vec![fp(destination,format),fp(source,format)],
        VectorArithmetic{vector_bits,element_bits,destination,left,right,..}=>vec![av(destination,vector_bits,element_bits),av(left,vector_bits,element_bits),av(right,vector_bits,element_bits)],
        VectorLogical{vector_bits,destination,left,right,..}=>vec![av(destination,vector_bits,8),av(left,vector_bits,8),av(right,vector_bits,8)],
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
