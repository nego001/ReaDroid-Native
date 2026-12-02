//! 123C: transactional single instruction execution in owned CPU state.
//! Only explicit byte encodings below are admitted. Static lifting alone
//! is not a semantic guarantee. No native instructions, memory operands,
//! flag updates, branches, system calls or Thumb IT state are supported.
use crate::{cpu_state as cpu,cpu_address_space as mem,instruction_route::Architecture as A,
    ir_lifter as lift,ir_eval as eval,ir::Width,register_alias::{self as alias,Storage},register_access::Register};
use std::collections::BTreeMap;
pub const MAX_INSTRUCTION:usize=15;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Architecture,Length,Memory(mem::Error),Unsupported,Decode,Invariant,Evaluation(eval::Error),State(cpu::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct RegisterChange{pub storage:Storage,pub before:u64,pub after:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Receipt{pub address:u64,pub next_address:u64,pub length:usize,pub change:Option<RegisterChange>}
#[derive(Clone,Copy)]
enum Expected{Nop,Mov{dst:Register,src:Option<Register>,immediate:u64}}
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
fn expected(arch:A,b:&[u8])->Option<Expected>{
    match arch{
        A::X86|A::X64=>xexpected(arch,b),
        A::A32 if b==0xe320f000u32.to_le_bytes()=>Some(Expected::Nop),
        A::A64 if b==0xd503201fu32.to_le_bytes()=>Some(Expected::Nop),
        _=>None,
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
    let expected=expected(arch,bytes).ok_or(Error::Unsupported)?;
    let p=lift::lift(arch,pc,bytes,None).map_err(|_|Error::Decode)?;
    if p.architecture!=arch||p.consumed!=length||p.stop!=lift::Stop::Complete||p.rows.len()!=1{return Err(Error::Decode)}
    let r=&p.rows[0];
    if r.address!=pc||r.length!=length{return Err(Error::Invariant)}
    let mut candidate=state.clone();
    candidate.advance_pc(length as u64).map_err(Error::State)?;
    let change=match (expected,r.coverage){
        (Expected::Nop,lift::Coverage::NoEffect)=>{
            if r.write.is_some()||!r.inputs.is_empty()||!r.arena.nodes().is_empty(){return Err(Error::Invariant)}
            None
        },
        (Expected::Mov{dst,src,immediate},lift::Coverage::GprOnly)=>{
            let w=r.write.ok_or(Error::Invariant)?;
            let expected_slice=alias::normalize(arch,dst,true).map_err(|_|Error::Invariant)?;
            if w.slice!=expected_slice{return Err(Error::Invariant)}
            let mut inputs=BTreeMap::new();
            let value=if let Some(src)=src{
                let slice=alias::normalize(arch,src,false).map_err(|_|Error::Invariant)?;
                if r.inputs.as_slice()!=[slice]{return Err(Error::Invariant)}
                let value=state.read(src).map_err(Error::State)?;
                let width=Width::new(slice.mask.count_ones() as u16).map_err(|_|Error::Invariant)?;
                let bits=eval::Bits::new(width,value.to_le_bytes()[..usize::from(width.bits())/8].to_vec()).map_err(Error::Evaluation)?;
                inputs.insert(0,eval::Value::Bits(bits));value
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
}
