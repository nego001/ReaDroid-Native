//! 123C: transactional single instruction execution in owned CPU state.
//! Only explicit byte encodings below are admitted. Static lifting alone
//! is not a semantic guarantee. No native instructions, memory operands,
//! flag updates, branches, system calls or Thumb IT state are supported.
use crate::{cpu_state as cpu,cpu_address_space as mem,instruction_route::Architecture as A,
    ir_lifter as lift,ir_eval as eval,ir::Width,register_alias::Storage};
use std::collections::BTreeMap;
pub const MAX_INSTRUCTION:usize=15;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Architecture,Length,Memory(mem::Error),Unsupported,Decode,Invariant,Evaluation(eval::Error),State(cpu::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct RegisterChange{pub storage:Storage,pub before:u64,pub after:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Receipt{pub address:u64,pub next_address:u64,pub length:usize,pub change:Option<RegisterChange>}
fn admitted(arch:A,b:&[u8])->bool{
    match arch{
        A::X86|A::X64=>b==[0x90]||(b.len()==5&&(0xb8..=0xbf).contains(&b[0])),
        A::A32=>b==0xe320f000u32.to_le_bytes(),
        A::A64=>b==0xd503201fu32.to_le_bytes(),
        A::Thumb=>false,
    }
}
/// Execute exactly one caller-selected instruction extent. The extent must
/// match the complete decoder result. No guessing past a region boundary.
/// Any failure preserves all CPU and memory state.
pub fn step(state:&mut cpu::Cpu,memory:&mem::AddressSpace,length:usize)->Result<Receipt,Error>{
    let arch=state.architecture();
    if arch!=memory.architecture(){return Err(Error::Architecture)}
    if length==0||length>MAX_INSTRUCTION{return Err(Error::Length)}
    let pc=state.pc();
    let bytes=memory.fetch(pc,length).map_err(Error::Memory)?;
    if !admitted(arch,bytes){return Err(Error::Unsupported)}
    let p=lift::lift(arch,pc,bytes,None).map_err(|_|Error::Decode)?;
    if p.architecture!=arch||p.consumed!=length||p.stop!=lift::Stop::Complete||p.rows.len()!=1{return Err(Error::Decode)}
    let r=&p.rows[0];
    if r.address!=pc||r.length!=length{return Err(Error::Invariant)}
    let mut candidate=state.clone();
    candidate.advance_pc(length as u64).map_err(Error::State)?;
    let change=match r.coverage{
        lift::Coverage::NoEffect=>{
            if r.write.is_some()||!r.inputs.is_empty()||!r.arena.nodes().is_empty(){return Err(Error::Invariant)}
            None
        },
        lift::Coverage::GprOnly=>{
            let w=r.write.ok_or(Error::Invariant)?;
            // The first admitted MOV family is an unprefixed imm32 to a
            // GPR; verify the lifted write against an independent encoding rule.
            if !matches!(arch,A::X86|A::X64)||length!=5||!r.inputs.is_empty()||
                w.slice.storage!=Storage::X86(bytes[0]-0xb8)||w.slice.mask!=0xffffffff||
                w.slice.zeroed!=if arch==A::X64{0xffffffff00000000}else{0}{
                return Err(Error::Invariant)
            }
            let values=eval::evaluate(&r.arena,&BTreeMap::new(),eval::MAX_WORK).map_err(Error::Evaluation)?;
            let Some(eval::Value::Bits(bits))=values.get(w.value.index() as usize)else{return Err(Error::Invariant)};
            if bits.width()!=Width::new(32).map_err(|_|Error::Invariant)?||bits.bytes()!=&bytes[1..5]{return Err(Error::Invariant)}
            let mut raw=[0u8;4];raw.copy_from_slice(bits.bytes());
            let after=u64::from(u32::from_le_bytes(raw));
            let before=state.read_storage(w.slice.storage).map_err(Error::State)?;
            candidate.write_storage(w.slice.storage,after).map_err(Error::State)?;
            Some(RegisterChange{storage:w.slice.storage,before,after})
        },
        lift::Coverage::Opaque=>return Err(Error::Unsupported),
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
        for b in [&[0x01,0xd8][..],&[0xf3,0x90],&[0x66,0xb8,1,0],&[0x8b,0x03],&[0x90,0x90],&[0xb8,1]]{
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
}
