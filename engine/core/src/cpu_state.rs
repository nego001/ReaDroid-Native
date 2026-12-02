//! 123A: bounded architecture-local CPU state, not instruction execution.
//! GPRs are initialized explicitly to zero by the laboratory constructor.
//! Flags start unknown; no implicit host flags, mode switching or ABI state.
//! PC validation covers width/alignment only, not mapped/canonical addresses.
use crate::{instruction_route::Architecture as A,register_access::Register,
    register_alias::{self as alias,Storage}};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Register,Value,Address,Alignment,Flag,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Flag{Carry,Zero,Sign,Overflow,Parity,Auxiliary,Negative}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Bit{Unknown,Clear,Set}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Cpu{
    arch:A,pc:u64,gprs:[u64;32],flags:[Bit;7],
}
impl Cpu{
    pub fn new(arch:A,pc:u64)->Result<Self,Error>{
        Self::validate_pc(arch,pc)?;
        Ok(Self{arch,pc,gprs:[0;32],flags:[Bit::Unknown;7]})
    }
    pub fn architecture(&self)->A{self.arch}
    pub fn pc(&self)->u64{self.pc}
    pub fn validate_pc(arch:A,pc:u64)->Result<(),Error>{
        if matches!(arch,A::X86|A::A32|A::Thumb)&&pc>u32::MAX as u64{return Err(Error::Address)}
        let alignment=match arch{A::A32|A::A64=>4,A::Thumb=>2,_=>1};
        if pc%alignment!=0{return Err(Error::Alignment)}
        Ok(())
    }
    pub fn set_pc(&mut self,pc:u64)->Result<(),Error>{
        Self::validate_pc(self.arch,pc)?;self.pc=pc;Ok(())
    }
    /// Nonwrapping advance for bounded laboratory stepping; a later
    /// architecture executor must implement any real architectural wrapping.
    pub fn advance_pc(&mut self,bytes:u64)->Result<(),Error>{
        let next=self.pc.checked_add(bytes).ok_or(Error::Overflow)?;
        self.set_pc(next)
    }
    fn index(&self,s:Storage)->Result<usize,Error>{
        match (self.arch,s){
            (A::X86,Storage::X86(i)) if i<8=>Ok(i as usize),
            (A::X64,Storage::X86(i)) if i<16=>Ok(i as usize),
            (A::A32|A::Thumb,Storage::Arm32(i)) if i<15=>Ok(i as usize),
            (A::A64,Storage::Arm64(i)) if i<31=>Ok(i as usize),
            (A::A64,Storage::Arm64Sp)=>Ok(31),
            _=>Err(Error::Register),
        }
    }
    pub fn storage_count(&self)->usize{
        match self.arch{A::X86=>8,A::X64=>16,A::A32|A::Thumb=>15,A::A64=>32}
    }
    pub fn read_storage(&self,s:Storage)->Result<u64,Error>{Ok(self.gprs[self.index(s)?])}
    pub fn write_storage(&mut self,s:Storage,value:u64)->Result<(),Error>{
        let i=self.index(s)?;
        if matches!(self.arch,A::X86|A::A32|A::Thumb)&&value>u32::MAX as u64{return Err(Error::Value)}
        self.gprs[i]=value;Ok(())
    }
    fn zero_register(&self,r:Register)->bool{
        self.arch==A::A64&&matches!(r,Register::Arm64{index:31,bits:32|64,stack:false})
    }
    pub fn read(&self,r:Register)->Result<u64,Error>{
        if self.zero_register(r){return Ok(0)}
        let s=alias::normalize(self.arch,r,false).map_err(|_|Error::Register)?;
        Ok((self.read_storage(s.storage)?&s.mask)>>s.mask.trailing_zeros())
    }
    /// Explicit state edit, not an instruction effect. Reject out-of-width
    /// values rather than silently truncating them. XZR/WZR writes discard.
    pub fn write(&mut self,r:Register,value:u64)->Result<(),Error>{
        if self.zero_register(r){
            if matches!(r,Register::Arm64{bits:32,..})&&value>u32::MAX as u64{return Err(Error::Value)}
            return Ok(())
        }
        let s=alias::normalize(self.arch,r,true).map_err(|_|Error::Register)?;
        let shift=s.mask.trailing_zeros();
        if value>(s.mask>>shift){return Err(Error::Value)}
        let i=self.index(s.storage)?;
        let next=(self.gprs[i]&!s.affected())|((value<<shift)&s.mask);
        self.gprs[i]=next;Ok(())
    }
    fn flag_index(&self,f:Flag)->Result<usize,Error>{
        use Flag::*;
        match (self.arch,f){
            (_,Carry)=>Ok(0),(_,Zero)=>Ok(1),(_,Overflow)=>Ok(3),
            (A::X86|A::X64,Sign)=>Ok(2),
            (A::X86|A::X64,Parity)=>Ok(4),
            (A::X86|A::X64,Auxiliary)=>Ok(5),
            (A::A32|A::Thumb|A::A64,Negative)=>Ok(6),
            _=>Err(Error::Flag),
        }
    }
    pub fn flag(&self,f:Flag)->Result<Bit,Error>{Ok(self.flags[self.flag_index(f)?])}
    pub fn set_flag(&mut self,f:Flag,value:Bit)->Result<(),Error>{
        let i=self.flag_index(f)?;self.flags[i]=value;Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn x(index:u8,bits:u8,high_byte:bool)->Register{Register::X86{index,bits,high_byte}}
    fn z(index:u8,bits:u8,stack:bool)->Register{Register::Arm64{index,bits,stack}}
    #[test]fn x64_partial_registers_preserve_and_dword_zero_extends(){
        let mut c=Cpu::new(A::X64,0x1000).unwrap();
        c.write(x(0,64,false),0x1122334455667788).unwrap();
        c.write(x(0,8,true),0xab).unwrap();assert_eq!(c.read(x(0,64,false)),Ok(0x112233445566ab88));
        assert_eq!(c.read(x(0,8,true)),Ok(0xab));
        c.write(x(0,16,false),0x1234).unwrap();assert_eq!(c.read(x(0,64,false)),Ok(0x1122334455661234));
        c.write(x(0,32,false),0x89abcdef).unwrap();assert_eq!(c.read(x(0,64,false)),Ok(0x89abcdef));
    }
    #[test]fn x86_width_and_register_constraints_are_atomic(){
        let mut c=Cpu::new(A::X86,0).unwrap();c.write(x(7,32,false),0xffffffff).unwrap();
        let before=c.clone();
        for r in [x(8,32,false),x(0,64,false),x(4,8,false),x(4,8,true),Register::Arm32(0)]{
            assert_eq!(c.write(r,1),Err(Error::Register));
        }
        assert_eq!(c.write(x(0,8,false),256),Err(Error::Value));
        assert_eq!(c.write_storage(Storage::X86(0),1u64<<32),Err(Error::Value));assert_eq!(c,before);
    }
    #[test]fn x64_extended_low_bytes_and_invalid_high_bytes(){
        let mut c=Cpu::new(A::X64,0).unwrap();c.write(x(15,64,false),0xff00).unwrap();
        c.write(x(15,8,false),0x5a).unwrap();assert_eq!(c.read(x(15,64,false)),Ok(0xff5a));
        assert_eq!(c.read(x(15,8,true)),Err(Error::Register));
        assert_eq!(c.read(x(16,64,false)),Err(Error::Register));
    }
    #[test]fn arm32_thumb_pc_is_separate_and_mode_explicit(){
        for a in [A::A32,A::Thumb]{
            let mut c=Cpu::new(a,0x1000).unwrap();c.write(Register::Arm32(14),0x12345678).unwrap();
            assert_eq!(c.read(Register::Arm32(14)),Ok(0x12345678));assert_eq!(c.read(Register::Arm32(15)),Err(Error::Register));
            assert_eq!(c.pc(),0x1000);assert_eq!(c.architecture(),a);
            assert_eq!(c.write(Register::Arm32(0),1u64<<32),Err(Error::Value));
        }
    }
    #[test]fn a64_writes_zero_extend_and_stack_is_separate(){
        let mut c=Cpu::new(A::A64,0).unwrap();c.write(z(30,64,false),u64::MAX).unwrap();
        c.write(z(30,32,false),0x81234567).unwrap();assert_eq!(c.read(z(30,64,false)),Ok(0x81234567));
        c.write(z(31,64,true),0x123456789abcdef0).unwrap();
        c.write(z(31,32,true),0x1234).unwrap();assert_eq!(c.read(z(31,64,true)),Ok(0x1234));
        assert_eq!(c.read(z(30,64,false)),Ok(0x81234567));assert_eq!(c.read(z(30,64,true)),Err(Error::Register));
    }
    #[test]fn a64_zero_register_discards_without_touching_sp(){
        let mut c=Cpu::new(A::A64,0).unwrap();c.write(z(31,64,true),0x1000).unwrap();let before=c.clone();
        c.write(z(31,64,false),u64::MAX).unwrap();c.write(z(31,32,false),0xffffffff).unwrap();
        assert_eq!(c.read(z(31,64,false)),Ok(0));assert_eq!(c.read(z(31,32,false)),Ok(0));
        assert_eq!(c.write(z(31,32,false),1u64<<32),Err(Error::Value));assert_eq!(c,before);
    }
    #[test]fn pc_width_alignment_and_overflow_do_not_mutate(){
        assert_eq!(Cpu::new(A::A32,2),Err(Error::Alignment));
        assert_eq!(Cpu::new(A::Thumb,1),Err(Error::Alignment));
        assert_eq!(Cpu::new(A::A64,6),Err(Error::Alignment));
        assert_eq!(Cpu::new(A::X86,1u64<<32),Err(Error::Address));
        let mut c=Cpu::new(A::X86,u32::MAX as u64).unwrap();let before=c.clone();
        assert_eq!(c.advance_pc(1),Err(Error::Address));assert_eq!(c,before);
        let mut c=Cpu::new(A::X64,u64::MAX).unwrap();assert_eq!(c.advance_pc(1),Err(Error::Overflow));assert_eq!(c.pc(),u64::MAX);
        let mut c=Cpu::new(A::Thumb,2).unwrap();c.advance_pc(2).unwrap();assert_eq!(c.pc(),4);
    }
    #[test]fn flags_are_unknown_and_architecture_specific(){
        let mut x=Cpu::new(A::X64,0).unwrap();assert_eq!(x.flag(Flag::Zero),Ok(Bit::Unknown));
        x.set_flag(Flag::Zero,Bit::Clear).unwrap();assert_eq!(x.flag(Flag::Zero),Ok(Bit::Clear));assert_eq!(x.flag(Flag::Carry),Ok(Bit::Unknown));
        assert_eq!(x.flag(Flag::Negative),Err(Error::Flag));
        let mut a=Cpu::new(A::A64,0).unwrap();assert_eq!(a.flag(Flag::Parity),Err(Error::Flag));
        a.set_flag(Flag::Negative,Bit::Set).unwrap();assert_eq!(a.flag(Flag::Negative),Ok(Bit::Set));
        a.set_flag(Flag::Negative,Bit::Unknown).unwrap();assert_eq!(a.flag(Flag::Negative),Ok(Bit::Unknown));
    }
    #[test]fn canonical_storage_counts_and_cross_architecture_rejection(){
        for (arch,count) in [(A::X86,8),(A::X64,16),(A::A32,15),(A::Thumb,15),(A::A64,32)]{
            let c=Cpu::new(arch,0).unwrap();assert_eq!(c.storage_count(),count);
            if arch!=A::A64{assert_eq!(c.read_storage(Storage::Arm64Sp),Err(Error::Register));}
        }
        let mut c=Cpu::new(A::A64,0).unwrap();c.write_storage(Storage::Arm64(0),42).unwrap();
        assert_eq!(c.read(z(0,64,false)),Ok(42));assert_eq!(c.read_storage(Storage::X86(0)),Err(Error::Register));
    }
}
