//! GPR access projection, not complete machine state or value evaluation.
//! Flags, PC, segment bases, vector state and memory contents are outside scope.
//! Unsupported instructions are barriers, never empty known effects.
//! Writes are possible effects under the recorded predicate, not proven kills.
use crate::{instruction_route as route,control_transfer as f,x86_decode as x,a32_decode as a,thumb_decode as t,aarch64_decode as z};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Register{X86{index:u8,bits:u8,high_byte:bool},Arm32(u8),Arm64{index:u8,bits:u8,stack:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Coverage{KnownGpr,Unknown,NotProjected}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Row{pub address:u64,pub offset:usize,pub length:usize,pub predicate:f::Predicate,pub coverage:Coverage,pub reads:Vec<Register>,pub writes:Vec<Register>}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub architecture:route::Architecture,pub consumed:usize,pub stop:f::Stop,pub rows:Vec<Row>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Flow(f::Error),Decode(route::DecodeError),Invariant}
#[derive(Default)]
struct Effects{reads:Vec<Register>,writes:Vec<Register>}
impl Effects{
    fn read(&mut self,r:Register){if !self.reads.contains(&r){self.reads.push(r)}}
    fn write(&mut self,r:Register){if !self.writes.contains(&r){self.writes.push(r)}}
    fn rw(&mut self,r:Register){self.read(r);self.write(r)}
    fn xmem(&mut self,m:x::Memory,bits:u8){if let x::Base::Register(index)=m.base{self.read(xr(index,bits));}if let Some(index)=m.index{self.read(xr(index,bits));}}
    fn xo(&mut self,o:x::Operand,bits:u8,addr:u8,read:bool,write:bool){
        let r=match o{x::Operand::Register(index)=>xr(index,bits),x::Operand::HighByte(index)=>Register::X86{index,bits:8,high_byte:true},x::Operand::Memory(m)=>{self.xmem(m,addr);return}};
        if read{self.read(r)}if write{self.write(r)}
    }
    fn ar(&mut self,r:u8,read:bool,write:bool){if read{self.read(Register::Arm32(r))}if write{self.write(Register::Arm32(r))}}
    fn zr(&mut self,r:u8,wide:bool,stack:bool,read:bool,write:bool){
        if r==31&&!stack{return}let r=Register::Arm64{index:r,bits:if wide{64}else{32},stack:r==31};
        if read{self.read(r)}if write{self.write(r)}
    }
}
fn xr(index:u8,bits:u8)->Register{Register::X86{index,bits,high_byte:false}}
fn x86(i:&x::Instruction,wide:bool,e:&mut Effects)->Coverage{
    use x::Op::*;use x::BinaryKind as K;
    let addr=i.address_width;let sp=xr(4,if wide{64}else{32});
    match i.op{
        Nop|Pause=>{},
        MoveImmediate{register,width,..}=>e.write(xr(register,width)),
        Binary{kind,width,destination,source}=>{e.xo(source,width,addr,true,false);e.xo(destination,width,addr,kind!=K::Mov,!matches!(kind,K::Cmp|K::Test));},
        BinaryImmediate{kind,width,operand,..}=>e.xo(operand,width,addr,kind!=K::Mov,!matches!(kind,K::Cmp|K::Test)),
        Lea{width,destination,memory}=>{e.xmem(memory,addr);e.write(xr(destination,width));},
        ExtendMove{destination_width,source_width,destination,source,..}=>{e.xo(source,source_width,addr,true,false);e.write(xr(destination,destination_width));},
        Multiply{width,destination,source}=>{e.xo(source,width,addr,true,false);e.rw(xr(destination,width));},
        MultiplyImmediate{width,destination,source,..}=>{e.xo(source,width,addr,true,false);e.write(xr(destination,width));},
        IncDec{register,..}=>{if i.bytes.contains(&0x66){return Coverage::NotProjected}e.rw(xr(register,32))},
        PushPop{pop,register,width}=>{e.rw(sp);let r=xr(register,width);if pop{e.write(r)}else{e.read(r)}},
        Return=>e.rw(sp),
        Branch{call,..}=>{if call{e.rw(sp)}},
        Unary{kind,width,operand}=>match kind{
            x::UnaryKind::Inc|x::UnaryKind::Dec|x::UnaryKind::Not|x::UnaryKind::Neg=>e.xo(operand,width,addr,true,true),
            x::UnaryKind::Push=>{e.xo(operand,width,addr,true,false);e.rw(sp);},
            // The current CFG does not model these indirect transfers. Fail closed
            // before exposing them to local or future inter-block data flow.
            x::UnaryKind::Call|x::UnaryKind::Jump=>return Coverage::NotProjected,
            _=>return Coverage::NotProjected,
        },
        _=>return Coverage::NotProjected,
    }Coverage::KnownGpr
}
fn arm(i:a::Instruction,e:&mut Effects)->Coverage{
    use a::Op::*;
    match i.op{
        Unknown=>return Coverage::Unknown,Nop=>{},
        DataImmediate{destination,source,..}=>{if let Some(r)=source{e.ar(r,true,false)}if let Some(r)=destination{e.ar(r,false,true)}},
        DataRegister{destination,source,operand,..}|DataRegisterShift{destination,source,operand,..}=>{
            if let Some(r)=source{e.ar(r,true,false)}e.ar(operand,true,false);
            if let DataRegisterShift{amount_register,..}=i.op{e.ar(amount_register,true,false)}
            if let Some(r)=destination{e.ar(r,false,true)}
        },
        Multiply{destination,left,right,accumulator,..}=>{e.ar(left,true,false);e.ar(right,true,false);if let Some(r)=accumulator{e.ar(r,true,false)}e.ar(destination,false,true)},
        LongMultiply{accumulate,high,low,left,right,..}=>{e.ar(left,true,false);e.ar(right,true,false);e.ar(high,accumulate,true);e.ar(low,accumulate,true)},
        MemoryImmediate{load,base,register,..}|MemoryWriteback{load,base,register,..}|MemoryRegister{load,base,register,..}=>{
            e.ar(base,true,matches!(i.op,MemoryWriteback{..}));if let MemoryRegister{offset,..}=i.op{e.ar(offset,true,false)}e.ar(register,!load,load)
        },
        BlockTransfer{load,writeback,base,list,..}=>{e.ar(base,true,writeback);for r in 0..16{if list&(1<<r)!=0{e.ar(r,!load,load)}}},
        Branch{link,..}=>{if link{e.ar(14,false,true)}},
        Exchange{link,register}=>{e.ar(register,true,false);if link{e.ar(14,false,true)}},
        _=>return Coverage::NotProjected,
    }Coverage::KnownGpr
}
fn thumb(i:t::Instruction,e:&mut Effects)->Coverage{
    use t::Op::*;
    match i.op{
        Unknown|It{..}=>return Coverage::Unknown,Nop=>{},
        WideMove{top,destination,..}=>e.ar(destination,top,true),
        WideAddSub{destination,source,..}|ShiftImmediate{destination,source,..}=>{e.ar(source,true,false);e.ar(destination,false,true)},
        AddSub{destination,source,operand,..}=>{e.ar(source,true,false);if let t::Operand::Register(r)=operand{e.ar(r,true,false)}e.ar(destination,false,true)},
        Immediate{kind,register,..}=>e.ar(register,kind!=t::ImmKind::Mov,kind!=t::ImmKind::Cmp),
        Alu{kind,rdn,source}=>{use t::AluKind as K;e.ar(source,true,false);e.ar(rdn,!matches!(kind,K::Rsb|K::Mvn),!matches!(kind,K::Tst|K::Cmp|K::Cmn));},
        HighRegister{kind,destination,source}=>{e.ar(source,true,false);e.ar(destination,kind!=t::HighKind::Mov,kind!=t::HighKind::Cmp)},
        MemoryRegister{load,base,register,offset,..}=>{e.ar(base,true,false);e.ar(offset,true,false);e.ar(register,!load,load)},
        MemoryImmediate{load,base,register,..}|MemoryWord{load,base,register,..}=>{e.ar(base,true,false);e.ar(register,!load,load)},
        StackList{pop,list}=>{e.ar(13,true,true);for r in 0..16{if list&(1<<r)!=0{e.ar(r,!pop,pop)}}},
        BlockTransfer{load,base,list}=>{e.ar(base,true,!load||list&(1<<base)==0);for r in 0..8{if list&(1<<r)!=0{e.ar(r,!load,load)}}},
        Branch{link,..}=>{if link{e.ar(14,false,true)}},
        Exchange{link,register}=>{e.ar(register,true,false);if link{e.ar(14,false,true)}},
        LiteralLoad{register,..}=>e.ar(register,false,true),
    }Coverage::KnownGpr
}
fn arm64(i:z::Instruction,e:&mut Effects)->Coverage{
    use z::Op::*;
    match i.op{
        Unknown=>return Coverage::Unknown,Nop=>{},
        AddSubImmediate{wide,set_flags,destination,source,..}=>{e.zr(source,wide,true,true,false);e.zr(destination,wide,!set_flags,false,true)},
        LogicalImmediate{wide,kind,destination,source,..}=>{e.zr(source,wide,false,true,false);e.zr(destination,wide,kind!=z::LogicalKind::Ands,false,true)},
        Bitfield{wide,kind,destination,source,..}=>{e.zr(source,wide,false,true,false);e.zr(destination,wide,false,kind==z::BitfieldKind::Merge,true)},
        Extract{wide,destination,left,right,..}|AddSubRegister{wide,destination,left,right,..}|LogicalRegister{wide,destination,left,right,..}|Divide{wide,destination,left,right,..}=>{e.zr(left,wide,false,true,false);e.zr(right,wide,false,true,false);e.zr(destination,wide,false,false,true)},
        MultiplyAdd{wide,destination,left,right,accumulator,..}=>{for r in [left,right,accumulator]{e.zr(r,wide,false,true,false)}e.zr(destination,wide,false,false,true)},
        VariableShift{wide,destination,source,amount_register,..}=>{for r in [source,amount_register]{e.zr(r,wide,false,true,false)}e.zr(destination,wide,false,false,true)},
        PcAddress{register,..}=>e.zr(register,true,false,false,true),
        LiteralLoad{width,signed,register,..}=>e.zr(register,width==8||signed,false,false,true),
        MemoryImmediate{load,width,base,register,..}=>{e.zr(base,true,true,true,false);e.zr(register,width==8,false,!load,load)},
        MemoryPair{load,width,base,first,second,..}=>{e.zr(base,true,true,true,false);for r in [first,second]{e.zr(r,width==8,false,!load,load)}},
        Branch{link,..}=>{if link{e.zr(30,true,false,false,true)}},
        Conditional{..}=>{},
        CompareBranch{wide,register,..}=>e.zr(register,wide,false,true,false),
        TestBranch{register,bit,..}=>e.zr(register,bit>=32,false,true,false),
        RegisterBranch{link,register}=>{e.zr(register,true,false,true,false);if link{e.zr(30,true,false,false,true)}},
        Return{register}=>e.zr(register,true,false,true,false),
        WideMove{kind,wide,register,..}=>e.zr(register,wide,false,kind==z::WideKind::Movk,true),
        _=>return Coverage::NotProjected,
    }Coverage::KnownGpr
}
pub fn analyze(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let flow=f::decode(architecture,pc,input).map_err(Error::Flow)?;
    let decoded=route::decode(architecture,pc,input).map_err(Error::Decode)?;
    let mut rows=Vec::new();
    let mut append=|address:u64,length:usize,mut e:Effects,mut coverage:Coverage|->Result<(),Error>{
        let r=flow.rows.get(rows.len()).ok_or(Error::Invariant)?;
        if r.address!=address||r.length!=length{return Err(Error::Invariant)}
        // PC accesses are outside the tracked GPR domain. Do not claim complete effects.
        if e.reads.iter().chain(&e.writes).any(|r|*r==Register::Arm32(15)){coverage=Coverage::NotProjected}
        if coverage!=Coverage::KnownGpr{e=Effects::default();}
        rows.push(Row{address,offset:r.offset,length,predicate:r.predicate,coverage,reads:e.reads,writes:e.writes});Ok(())
    };
    match decoded{
        route::Page::X86(p)|route::Page::X64(p)=>for i in p.instructions{let mut e=Effects::default();let c=x86(&i,architecture==route::Architecture::X64,&mut e);append(i.address,i.bytes.len(),e,c)?},
        route::Page::A32(p)=>for i in p{let mut e=Effects::default();let c=arm(i,&mut e);append(i.address as u64,4,e,c)?},
        route::Page::Thumb(p)=>for i in p{let mut e=Effects::default();let c=thumb(i,&mut e);append(i.address as u64,i.width() as usize,e,c)?},
        route::Page::A64(p)=>for i in p{let mut e=Effects::default();let c=arm64(i,&mut e);append(i.address,4,e,c)?},
    }
    if rows.len()!=flow.rows.len(){return Err(Error::Invariant)}
    Ok(Analysis{architecture,consumed:flow.consumed,stop:flow.stop,rows})
}
