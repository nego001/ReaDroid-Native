//! 123C–F: transactional single instruction execution in owned CPU state.
//! Only explicit byte encodings below are admitted. Static lifting alone
//! is not a semantic guarantee. No native instructions, memory operands,
//! flag updates, branches, system calls or active Thumb IT execution.
//! Thumb requires a caller-established inactive IT context at the exact PC.
use crate::{cpu_state as cpu,cpu_address_space as mem,instruction_route::Architecture as A,
    ir_lifter as lift,ir_eval as eval,ir::Width,register_alias::{self as alias,Storage},register_access::Register,thumb_decode as thumb};
use std::collections::BTreeMap;
pub const MAX_INSTRUCTION:usize=15;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Architecture,Length,Memory(mem::Error),Unsupported,Decode,Invariant,Evaluation(eval::Error),State(cpu::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct RegisterChange{pub storage:Storage,pub before:u64,pub after:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Receipt{pub address:u64,pub next_address:u64,pub length:usize,pub change:Option<RegisterChange>}
#[derive(Clone,Copy)]
enum Expected{Nop,Mov{dst:Register,src:Option<Register>,immediate:u64},ArmImmediate{dst:Register,src:Register,immediate:u32,op:ArmOp}}
#[derive(Clone,Copy)]
enum ArmOp{Add,Sub,And,Or,Xor}
fn xregister(index:u8,bits:u8,rex:bool)->Register{
    if bits==8&&!rex&&(4..8).contains(&index){Register::X86{index:index-4,bits,high_byte:true}}
    else{Register::X86{index,bits,high_byte:false}}
}
fn xexpected(arch:A,b:&[u8])->Option<Expected>{
    if b==[0x90]{return Some(Expected::Nop)}
    let mut p=0;let mut narrow=false;let mut rex=None;
    if b.first()==Some(&0x66){narrow=true;p+=1;}
    if arch==A::X64&&b.get(p).is_some_and(|n|(0x40..=0x4f).contains(n)){
        rex=Some(b[p]);p+=1;
    }
    // Conservative: no combined operand/REX prefixes or ignored prefixes.
    if narrow&&rex.is_some(){return None}
    let r=rex.unwrap_or(0);let op=*b.get(p)?;p+=1;
    let width=if r&8!=0{64}else if narrow{16}else{32};
    let extended=(r&1)<<3;
    if (0xb0..=0xbf).contains(&op){
        // For opcode-embedded registers only W and B have admitted meanings.
        if r&6!=0{return None}
        let bits=if op<0xb8{8}else{width};
        if bits==8&&(narrow||r&8!=0){return None}
        let n=usize::from(bits)/8;
        if b.len()!=p+n{return None}
        let mut raw=[0u8;8];raw[..n].copy_from_slice(&b[p..]);
        return Some(Expected::Mov{dst:xregister((op&7)|extended,bits,rex.is_some()),src:None,immediate:u64::from_le_bytes(raw)})
    }
    if (0x88..=0x8b).contains(&op){
        if r&2!=0||b.len()!=p+1{return None}
        let modrm=b[p];if modrm>>6!=3{return None}
        let bits=if op&1==0{8}else{width};
        if bits==8&&(narrow||r&8!=0){return None}
        let reg=xregister(((modrm>>3)&7)|((r&4)<<1),bits,rex.is_some());
        let rm=xregister((modrm&7)|extended,bits,rex.is_some());
        let (dst,src)=if op&2==0{(rm,reg)}else{(reg,rm)};
        return Some(Expected::Mov{dst,src:Some(src),immediate:0})
    }
    None
}
fn arm_expected(b:&[u8])->Option<Expected>{
    let word=u32::from_le_bytes(b.try_into().ok()?);
    if word==0xe320f000{return Some(Expected::Nop)}
    // AL condition, immediate data processing, S=0 only.
    if word&0xfe100000!=0xe2000000{return None}
    let dst=((word>>12)&15) as u8;let src=((word>>16)&15) as u8;
    // Keep SP, PC and special aliases outside this initial profile.
    if dst>=13{return None}
    let op=(word>>21)&15;
    let immediate=(word&255).rotate_right(((word>>8)&15)*2);
    if op==13{
        if src!=0{return None}
        return Some(Expected::Mov{dst:Register::Arm32(dst),src:None,immediate:u64::from(immediate)})
    }
    if src>=13{return None}
    let op=match op{0=>ArmOp::And,1=>ArmOp::Xor,2=>ArmOp::Sub,4=>ArmOp::Add,12=>ArmOp::Or,_=>return None};
    Some(Expected::ArmImmediate{dst:Register::Arm32(dst),src:Register::Arm32(src),immediate,op})
}
fn thumb_expected(b:&[u8])->Option<Expected>{
    if b==[0,0xbf]{return Some(Expected::Nop)}
    if b.len()!=4{return None}
    let h=u16::from_le_bytes([b[0],b[1]]);let l=u16::from_le_bytes([b[2],b[3]]);
    if l&0x8000!=0{return None}
    let dst=((l>>8)&15) as u8;if dst>=13{return None}
    let key=h&0xfbf0;
    let imm=(((h>>10)&1)<<11)|(((l>>12)&7)<<8)|(l&255);
    if key==0xf240{
        let v=((h&15)<<12)|imm;
        return Some(Expected::Mov{dst:Register::Arm32(dst),src:None,immediate:u64::from(v)})
    }
    let src=(h&15) as u8;if src>=13{return None}
    let op=match key{0xf200=>ArmOp::Add,0xf2a0=>ArmOp::Sub,_=>return None};
    Some(Expected::ArmImmediate{dst:Register::Arm32(dst),src:Register::Arm32(src),immediate:u32::from(imm),op})
}
fn a64_expected(b:&[u8])->Option<Expected>{
    let w=u32::from_le_bytes(b.try_into().ok()?);
    if w==0xd503201f{return Some(Expected::Nop)}
    let wide=w>>31!=0;
    let bits=if wide{64}else{32};
    let mask=if wide{u64::MAX}else{u32::MAX as u64};
    let dst=(w&31) as u8;
    if w&0x1f800000==0x12800000{
        let half=(w>>21)&3;
        if (!wide&&half>=2)||dst==31{return None}
        let raw=u64::from((w>>5)&0xffff)<<(half*16);
        let immediate=match (w>>29)&3{0=>!raw&mask,2=>raw,_=>return None};
        return Some(Expected::Mov{dst:Register::Arm64{index:dst,bits,stack:false},src:None,immediate})
    }
    // ADD/SUB immediate, S=0: register 31 denotes SP, never XZR/WZR.
    if w&0x3f800000==0x11000000{
        let src=((w>>5)&31) as u8;
        let immediate=((w>>10)&0xfff)<<if w&(1<<22)!=0{12}else{0};
        let op=if w&(1<<30)!=0{ArmOp::Sub}else{ArmOp::Add};
        return Some(Expected::ArmImmediate{
            dst:Register::Arm64{index:dst,bits,stack:dst==31},
            src:Register::Arm64{index:src,bits,stack:src==31},immediate,op})
    }
    None
}
fn expected(arch:A,b:&[u8])->Option<Expected>{
    match arch{
        A::X86|A::X64=>xexpected(arch,b),
        A::A32=>arm_expected(b),
        A::Thumb=>thumb_expected(b),
        A::A64=>a64_expected(b),
    }
}
/// Execute exactly one caller-selected instruction extent. The extent must
/// match the complete decoder result. No guessing past a region boundary.
/// Any failure preserves all CPU and memory state.
pub fn step(state:&mut cpu::Cpu,memory:&mem::AddressSpace,length:usize)->Result<Receipt,Error>{
    step_with_context(state,memory,length,None)
}
/// Thumb requires an explicit, inactive IT context at the instruction boundary.
/// This is caller-provided laboratory evidence, not inferred control flow.
pub fn step_with_context(state:&mut cpu::Cpu,memory:&mem::AddressSpace,length:usize,entry:Option<thumb::Context>)->Result<Receipt,Error>{
    let arch=state.architecture();
    if arch!=memory.architecture(){return Err(Error::Architecture)}
    if length==0||length>MAX_INSTRUCTION{return Err(Error::Length)}
    let pc=state.pc();
    if arch==A::Thumb{
        let c=entry.ok_or(Error::Unsupported)?;
        if u64::from(c.next_address())!=pc||c.pending_condition().is_some(){return Err(Error::Unsupported)}
    }else if entry.is_some(){return Err(Error::Unsupported)}
    let bytes=memory.fetch(pc,length).map_err(Error::Memory)?;
    let expected=expected(arch,bytes).ok_or(Error::Unsupported)?;
    let p=lift::lift(arch,pc,bytes,entry).map_err(|_|Error::Decode)?;
    if p.architecture!=arch||p.consumed!=length||p.stop!=lift::Stop::Complete||p.rows.len()!=1{return Err(Error::Decode)}
    let r=&p.rows[0];
    if r.address!=pc||r.length!=length{return Err(Error::Invariant)}
    let mut candidate=state.clone();
    candidate.advance_pc(length as u64).map_err(Error::State)?;
    if arch==A::Thumb&&!p.thumb_exit.is_some_and(|c|u64::from(c.next_address())==candidate.pc()&&c.pending_condition().is_none()){return Err(Error::Invariant)}
    let change=match (expected,r.coverage){
        (Expected::Nop,lift::Coverage::NoEffect)=>{
            if r.write.is_some()||!r.inputs.is_empty()||!r.arena.nodes().is_empty(){return Err(Error::Invariant)}
            None
        },
        (Expected::Mov{..}|Expected::ArmImmediate{..},lift::Coverage::GprOnly)=>{
            let w=r.write.ok_or(Error::Invariant)?;
            let (dst,src,immediate,arm)=match expected{
                Expected::Mov{dst,src,immediate}=>(dst,src,immediate,None),
                Expected::ArmImmediate{dst,src,immediate,op}=>(dst,Some(src),u64::from(immediate),Some(op)),
                _=>return Err(Error::Invariant),
            };
            let expected_slice=alias::normalize(arch,dst,true).map_err(|_|Error::Invariant)?;
            if w.slice!=expected_slice{return Err(Error::Invariant)}
            let mut inputs=BTreeMap::new();
            let value=if let Some(src)=src{
                let slice=alias::normalize(arch,src,false).map_err(|_|Error::Invariant)?;
                if r.inputs.as_slice()!=[slice]{return Err(Error::Invariant)}
                let value=state.read(src).map_err(Error::State)?;
                let width=Width::new(slice.mask.count_ones() as u16).map_err(|_|Error::Invariant)?;
                let bits=eval::Bits::new(width,value.to_le_bytes()[..usize::from(width.bits())/8].to_vec()).map_err(Error::Evaluation)?;
                inputs.insert(0,eval::Value::Bits(bits));
                if let Some(op)=arm{
                    let i=immediate;
                    let raw=match op{ArmOp::Add=>value.wrapping_add(i),ArmOp::Sub=>value.wrapping_sub(i),ArmOp::And=>value&i,ArmOp::Or=>value|i,ArmOp::Xor=>value^i};
                    match width.bits(){32=>raw&0xffffffff,64=>raw,_=>return Err(Error::Invariant)}
                }else{value}
            }else{
                if !r.inputs.is_empty(){return Err(Error::Invariant)}
                immediate
            };
            let values=eval::evaluate(&r.arena,&inputs,eval::MAX_WORK).map_err(Error::Evaluation)?;
            let Some(eval::Value::Bits(bits))=values.get(w.value.index() as usize)else{return Err(Error::Invariant)};
            let width=Width::new(w.slice.mask.count_ones() as u16).map_err(|_|Error::Invariant)?;
            if bits.width()!=width||bits.bytes()!=&value.to_le_bytes()[..usize::from(width.bits())/8]{return Err(Error::Invariant)}
            let before=state.read_storage(w.slice.storage).map_err(Error::State)?;
            candidate.write(dst,value).map_err(Error::State)?;
            let after=candidate.read_storage(w.slice.storage).map_err(Error::State)?;
            Some(RegisterChange{storage:w.slice.storage,before,after})
        },
        (_,lift::Coverage::Opaque)=>return Err(Error::Unsupported),
        _=>return Err(Error::Invariant),
    };
    let receipt=Receipt{address:pc,next_address:candidate.pc(),length,change};
    *state=candidate;
    Ok(receipt)
}
#[cfg(test)]
mod tests{
    use super::*;
    use cpu::{Flag,Bit};
    const RX:mem::Permissions=mem::Permissions{read:true,write:false,execute:true};
    const RW:mem::Permissions=mem::Permissions{read:true,write:true,execute:false};
    fn setup(a:A,pc:u64,b:&[u8],p:mem::Permissions)->(cpu::Cpu,mem::AddressSpace){
        let c=cpu::Cpu::new(a,pc).unwrap();let mut m=mem::AddressSpace::new(a,mem::Limits{regions:4,bytes:64}).unwrap();
        m.map_bytes(pc,b,p).unwrap();(c,m)
    }
    #[test]fn actual_x64_mov_and_nop_from_virtual_memory(){
        let (mut c,m)=setup(A::X64,0x1000,&[0xb8,0x78,0x56,0x34,0x12,0x90],RX);
        c.write_storage(Storage::X86(0),u64::MAX).unwrap();c.set_flag(Flag::Carry,Bit::Set).unwrap();
        let r=step(&mut c,&m,5).unwrap();
        assert_eq!(r.change,Some(RegisterChange{storage:Storage::X86(0),before:u64::MAX,after:0x12345678}));
        assert_eq!(c.pc(),0x1005);assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x12345678));
        assert_eq!(step(&mut c,&m,1).unwrap().change,None);assert_eq!(c.pc(),0x1006);
        assert_eq!(c.flag(Flag::Carry),Ok(Bit::Set));
        assert_eq!(m.read(0x1000,6),Ok(&[0xb8,0x78,0x56,0x34,0x12,0x90][..]));
    }
    #[test]fn all_unprefixed_mov_destinations_and_immediates(){
        for arch in [A::X86,A::X64]{for index in 0..8u8{
            let (mut c,m)=setup(arch,0,&[0xb8+index,0xff,0xff,0xff,0xff],RX);
            let r=step(&mut c,&m,5).unwrap();assert_eq!(r.change.unwrap().storage,Storage::X86(index));
            assert_eq!(c.read_storage(Storage::X86(index)),Ok(0xffffffff));
            assert_eq!(c.pc(),5);
        }}
    }
    #[test]fn arm_nop_preserves_registers_and_flags(){
        for (a,w) in [(A::A32,0xe320f000u32),(A::A64,0xd503201fu32)]{
            let (mut c,m)=setup(a,0x1000,&w.to_le_bytes(),RX);
            c.set_flag(Flag::Negative,Bit::Set).unwrap();
            let mut expected=c.clone();expected.set_pc(0x1004).unwrap();
            assert_eq!(step(&mut c,&m,4).unwrap().change,None);assert_eq!(c,expected);
        }
    }
    #[test]fn unmodeled_instructions_and_prefixes_never_advance(){
        for b in [&[0x01,0xd8][..],&[0xf3,0x90],&[0x66,0x66,0xb8,1,0],&[0x8b,0x03],&[0x90,0x90],&[0xb8,1]]{
            let (mut c,m)=setup(A::X64,0,b,RX);let before=c.clone();
            assert_eq!(step(&mut c,&m,b.len()),Err(Error::Unsupported));assert_eq!(c,before);
        }
    }
    #[test]fn thumb_without_context_is_not_executed(){
        let (mut c,m)=setup(A::Thumb,0,&[0,0xbf],RX);let before=c.clone();
        assert_eq!(step(&mut c,&m,2),Err(Error::Unsupported));assert_eq!(c,before);
    }
    #[test]fn memory_permission_and_extent_fail_atomically(){
        let (mut c,m)=setup(A::X86,0,&[0x90],RW);let before=c.clone();
        assert_eq!(step(&mut c,&m,1),Err(Error::Memory(mem::Error::Permission(mem::Access::Execute))));assert_eq!(c,before);
        let (mut c,m)=setup(A::X86,0,&[0xb8,1],RX);let before=c.clone();
        assert_eq!(step(&mut c,&m,5),Err(Error::Memory(mem::Error::CrossRegion)));assert_eq!(c,before);
    }
    #[test]fn mismatched_architecture_and_invalid_length(){
        let (mut c,_)=setup(A::X64,0,&[0x90],RX);let (_,m)=setup(A::X86,0,&[0x90],RX);let before=c.clone();
        assert_eq!(step(&mut c,&m,1),Err(Error::Architecture));assert_eq!(c,before);
        let (mut c,m)=setup(A::X64,0,&[0x90],RX);let before=c.clone();
        assert_eq!(step(&mut c,&m,0),Err(Error::Length));assert_eq!(step(&mut c,&m,16),Err(Error::Length));assert_eq!(c,before);
    }
    #[test]fn pc_boundary_failure_keeps_registers_unchanged(){
        let (mut c,m)=setup(A::X86,u32::MAX as u64-4,&[0xb8,1,0,0,0],RX);let before=c.clone();
        // The decoder can itself reject a window at the address boundary.
        assert!(step(&mut c,&m,5).is_err());assert_eq!(c,before);
    }

    #[test]fn x86_immediate_partial_and_high_byte(){
        let (mut c,m)=setup(A::X86,0,&[0xb4,0xab,0x66,0xb8,0x34,0x12,0xb0,0xef],RX);
        c.write_storage(Storage::X86(0),0x12345678).unwrap();
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x1234ab78));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x12341234));
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x123412ef));
    }
    #[test]fn x64_rex_immediate_and_extended_registers(){
        let (mut c,m)=setup(A::X64,0,&[0x49,0xb8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x41,0xb0,0xaa,0x41,0xb8,1,2,3,4],RX);
        step(&mut c,&m,10).unwrap();assert_eq!(c.read_storage(Storage::X86(8)),Ok(0x1122334455667788));
        step(&mut c,&m,3).unwrap();assert_eq!(c.read_storage(Storage::X86(8)),Ok(0x11223344556677aa));
        step(&mut c,&m,6).unwrap();assert_eq!(c.read_storage(Storage::X86(8)),Ok(0x04030201));
    }
    #[test]fn rex_changes_high_byte_to_low_stack_byte(){
        let (mut c,m)=setup(A::X64,0,&[0xb4,0x12,0x40,0xb4,0x34],RX);
        c.write_storage(Storage::X86(4),0x1122334455667788).unwrap();
        step(&mut c,&m,2).unwrap();step(&mut c,&m,3).unwrap();
        assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x1200));assert_eq!(c.read_storage(Storage::X86(4)),Ok(0x1122334455667734));
    }
    #[test]fn register_moves_both_directions_and_prestate_alias(){
        let (mut c,m)=setup(A::X64,0,&[0x89,0xd8,0x8b,0xc8,0x88,0xc4,0x8a,0xd4],RX);
        c.write_storage(Storage::X86(3),0x1122334455667788).unwrap();
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x55667788));
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(1)),Ok(0x55667788));
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x55668888));
        step(&mut c,&m,2).unwrap();assert_eq!(c.read_storage(Storage::X86(2)),Ok(0x88));
    }
    #[test]fn x64_extended_reg_to_reg_preserves_full_width(){
        let (mut c,m)=setup(A::X64,0,&[0x4d,0x89,0xc1,0x4d,0x8b,0xd1],RX);
        c.write_storage(Storage::X86(8),0xfedcba9876543210).unwrap();
        step(&mut c,&m,3).unwrap();assert_eq!(c.read_storage(Storage::X86(9)),Ok(0xfedcba9876543210));
        step(&mut c,&m,3).unwrap();assert_eq!(c.read_storage(Storage::X86(10)),Ok(0xfedcba9876543210));
    }
    #[test]fn word_register_move_preserves_upper_and_flags(){
        let (mut c,m)=setup(A::X64,0,&[0x66,0x89,0xd8],RX);
        c.write_storage(Storage::X86(0),0x1122334455667788).unwrap();c.write_storage(Storage::X86(3),0x1234).unwrap();
        c.set_flag(Flag::Zero,Bit::Set).unwrap();step(&mut c,&m,3).unwrap();
        assert_eq!(c.read_storage(Storage::X86(0)),Ok(0x1122334455661234));assert_eq!(c.flag(Flag::Zero),Ok(Bit::Set));
    }
    #[test]fn nonadmitted_prefixes_and_memory_forms_stay_atomic(){
        for b in [&[0x48,0x90][..],&[0x66,0x48,0x89,0xd8],&[0x48,0x89,0x03],&[0x42,0x89,0xd8],&[0x40,0x40,0x88,0xc0],&[0xc7,0xc0,1,0,0,0]]{
            let (mut c,m)=setup(A::X64,0,b,RX);let before=c.clone();
            assert_eq!(step(&mut c,&m,b.len()),Err(Error::Unsupported));assert_eq!(c,before);
        }
    }

    #[test]fn a32_mov_rotated_immediate_and_add_wrap(){
        let words=[0xe3a004ffu32,0xe2801001,0xe2812001];
        let bytes:Vec<u8>=words.into_iter().flat_map(u32::to_le_bytes).collect();
        let (mut c,m)=setup(A::A32,0,&bytes,RX);
        c.set_flag(Flag::Carry,Bit::Set).unwrap();
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(Register::Arm32(0)),Ok(0xff000000));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(Register::Arm32(1)),Ok(0xff000001));
        c.write(Register::Arm32(1),0xffffffff).unwrap();
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(Register::Arm32(2)),Ok(0));
        assert_eq!(c.flag(Flag::Carry),Ok(Bit::Set));assert_eq!(c.pc(),12);
    }
    #[test]fn a32_logical_and_subtract_vectors(){
        let words=[0xe20010ffu32,0xe3802101,0xe220300f,0xe2404001];
        let bytes:Vec<u8>=words.into_iter().flat_map(u32::to_le_bytes).collect();
        let (mut c,m)=setup(A::A32,0,&bytes,RX);c.write(Register::Arm32(0),0x12345678).unwrap();
        for _ in 0..4{step(&mut c,&m,4).unwrap();}
        assert_eq!(c.read(Register::Arm32(1)),Ok(0x78));
        assert_eq!(c.read(Register::Arm32(2)),Ok(0x52345678));
        assert_eq!(c.read(Register::Arm32(3)),Ok(0x12345677));
        assert_eq!(c.read(Register::Arm32(4)),Ok(0x12345677));
    }
    #[test]fn a32_predicated_flags_and_special_registers_rejected(){
        for word in [0x03a00001u32,0xe3b00001,0xe3a0f001,0xe28d0001,0xe280d001,0xe2a00001]{
            let (mut c,m)=setup(A::A32,0,&word.to_le_bytes(),RX);let old=c.clone();
            assert_eq!(step(&mut c,&m,4),Err(Error::Unsupported));assert_eq!(c,old);
        }
    }
    #[test]fn thumb_movw_addw_subw_and_nop(){
        let bytes=[0x41,0xf2,0x34,0x20,0x00,0xf2,0x01,0x01,0xa1,0xf2,0x02,0x02,0x00,0xbf];
        let (mut c,m)=setup(A::Thumb,0,&bytes,RX);c.set_flag(Flag::Zero,Bit::Set).unwrap();
        for (pc,len) in [(0,4),(4,4),(8,4),(12,2)]{step_with_context(&mut c,&m,len,Some(thumb::Context::outside(pc))).unwrap();}
        assert_eq!(c.read(Register::Arm32(0)),Ok(0x1234));
        assert_eq!(c.read(Register::Arm32(1)),Ok(0x1235));
        assert_eq!(c.read(Register::Arm32(2)),Ok(0x1233));
        assert_eq!(c.pc(),14);assert_eq!(c.flag(Flag::Zero),Ok(Bit::Set));
    }
    #[test]fn thumb_context_discontinuity_and_active_it_rejected(){
        let (mut c,m)=setup(A::Thumb,2,&[0x40,0xf2,1,0],RX);let old=c.clone();
        let (_,active)=thumb::decode_context(0,&[0x08,0xbf],thumb::Context::outside(0)).unwrap();
        for context in [None,Some(thumb::Context::outside(0)),Some(active)]{
            assert_eq!(step_with_context(&mut c,&m,4,context),Err(Error::Unsupported));assert_eq!(c,old);
        }
    }
    #[test]fn thumb_it_movt_flags_and_pc_relative_rejected(){
        for b in [&[0x08,0xbf][..],&[0xc0,0xf2,1,0],&[1,0x20],&[0x0f,0xf2,1,0],&[0x40,0xf2,1,0x0d]]{
            let (mut c,m)=setup(A::Thumb,0,b,RX);let old=c.clone();
            assert_eq!(step_with_context(&mut c,&m,b.len(),Some(thumb::Context::outside(0))),Err(Error::Unsupported));assert_eq!(c,old);
        }
    }
    #[test]fn thumb_wrap_and_context_for_wrong_architecture(){
        let (mut c,m)=setup(A::Thumb,0,&[0,0xf2,1,0],RX);c.write(Register::Arm32(0),0xffffffff).unwrap();
        step_with_context(&mut c,&m,4,Some(thumb::Context::outside(0))).unwrap();assert_eq!(c.read(Register::Arm32(0)),Ok(0));
        let (mut c,m)=setup(A::X86,0,&[0x90],RX);let old=c.clone();
        assert_eq!(step_with_context(&mut c,&m,1,Some(thumb::Context::outside(0))),Err(Error::Unsupported));assert_eq!(c,old);
    }

    fn a64_setup(words:&[u32])->(cpu::Cpu,mem::AddressSpace){
        let bytes:Vec<u8>=words.iter().flat_map(|w|w.to_le_bytes()).collect();
        setup(A::A64,0x1000,&bytes,RX)
    }
    fn x(index:u8,bits:u8,stack:bool)->Register{Register::Arm64{index,bits,stack}}
    #[test]fn a64_movz_movn_wide_shift_and_zero_extension(){
        let (mut c,m)=a64_setup(&[0xd2e24680,0x52a24681,0x92800002,0x12800003]);
        c.write(x(1,64,false),u64::MAX).unwrap();
        c.write(x(3,64,false),u64::MAX).unwrap();
        for _ in 0..4{step(&mut c,&m,4).unwrap();}
        assert_eq!(c.read(x(0,64,false)),Ok(0x1234000000000000));
        assert_eq!(c.read(x(1,64,false)),Ok(0x12340000));
        assert_eq!(c.read(x(2,64,false)),Ok(u64::MAX));
        assert_eq!(c.read(x(3,64,false)),Ok(0xffffffff));
        assert_eq!(c.pc(),0x1010);
    }
    #[test]fn a64_add_and_sub_wrap_at_selected_width(){
        let (mut c,m)=a64_setup(&[0x91000401,0xd1000422,0x11000463,0x51000464]);
        c.write(x(0,64,false),u64::MAX).unwrap();
        c.write(x(3,64,false),u64::MAX).unwrap();
        for _ in 0..4{step(&mut c,&m,4).unwrap();}
        assert_eq!(c.read(x(1,64,false)),Ok(0));
        assert_eq!(c.read(x(2,64,false)),Ok(u64::MAX));
        assert_eq!(c.read(x(3,64,false)),Ok(0));
        assert_eq!(c.read(x(4,64,false)),Ok(0xffffffff));
    }
    #[test]fn a64_shifted_immediates_and_prestate(){
        let (mut c,m)=a64_setup(&[0x91400400,0xd1400801]);
        c.write(x(0,64,false),0x100000001).unwrap();
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(0,64,false)),Ok(0x100001001));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(1,64,false)),Ok(0xfffff001));
    }
    #[test]fn a64_sp_and_wsp_are_not_zero_register(){
        let (mut c,m)=a64_setup(&[0x910043ff,0x910003e0,0x110007ff]);
        c.write(x(31,64,true),0x100002000).unwrap();
        let r=step(&mut c,&m,4).unwrap();
        assert_eq!(r.change,Some(RegisterChange{storage:Storage::Arm64Sp,before:0x100002000,after:0x100002010}));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(0,64,false)),Ok(0x100002010));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(31,64,true)),Ok(0x2011));
        assert_eq!(c.read(x(31,64,false)),Ok(0));
    }
    #[test]fn a64_flags_unchanged_by_nonflag_operations(){
        let (mut c,m)=a64_setup(&[0x52800020,0x11000400,0x51000400,0xd503201f]);
        for (flag,bit) in [(Flag::Negative,Bit::Set),(Flag::Zero,Bit::Clear),(Flag::Carry,Bit::Set),(Flag::Overflow,Bit::Unknown)]{c.set_flag(flag,bit).unwrap();}
        for _ in 0..4{step(&mut c,&m,4).unwrap();}
        for (flag,bit) in [(Flag::Negative,Bit::Set),(Flag::Zero,Bit::Clear),(Flag::Carry,Bit::Set),(Flag::Overflow,Bit::Unknown)]{assert_eq!(c.flag(flag),Ok(bit));}
        assert_eq!(c.read(x(0,64,false)),Ok(1));
    }
    #[test]fn a64_rejects_movk_reserved_zr_and_flag_setting(){
        for word in [0xf2800020u32,0x52c00020,0x32800000,0xd280003f,0xb1000400,0xf100041f,0xd4000001,0x14000000]{
            let (mut c,m)=a64_setup(&[word]);let before=c.clone();
            assert_eq!(step(&mut c,&m,4),Err(Error::Unsupported));assert_eq!(c,before);
        }
    }
    #[test]fn a64_high_register_and_width_boundaries(){
        let (mut c,m)=a64_setup(&[0xd29ffffe,0x910007de,0x110003c1]);
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(30,64,false)),Ok(0xffff));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(30,64,false)),Ok(0x10000));
        step(&mut c,&m,4).unwrap();assert_eq!(c.read(x(1,64,false)),Ok(0x10000));
    }
    #[test]fn a64_instruction_extent_never_commits_partial_state(){
        let (mut c,m)=a64_setup(&[0x91000400,0xd503201f]);let before=c.clone();
        assert_eq!(step(&mut c,&m,8),Err(Error::Unsupported));assert_eq!(c,before);
        assert_eq!(step(&mut c,&m,2),Err(Error::Unsupported));assert_eq!(c,before);
    }
}
