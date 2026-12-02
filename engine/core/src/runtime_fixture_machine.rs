//! Experimental 122D: actual execution of a deliberately small, closed
//! laboratory instruction set. Not a PE/ELF/DEX loader or OS sandbox.
//! No host syscalls, filesystem, network, native process or external code.
//! Logical instruction/memory/output budgets; no wall-clock enforcement.
//! This provider is deliberately separate from PE admission declarations.
use crate::Cancellation;
pub const MAX_CODE:usize=4096;
pub const MAX_MEMORY:usize=65536;
pub const MAX_OUTPUT:usize=4096;
pub const MAX_STEPS:u64=1_000_000;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Instruction{Set{reg:u8,value:u32},Add{dst:u8,src:u8},Load{reg:u8,offset:u32},Store{reg:u8,offset:u32},Emit{reg:u8},Jump{target:u16},JumpNonzero{reg:u8,target:u16},Halt{code:i32}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub memory:usize,pub output:usize,pub steps:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Code,Register,Address,Target,StepBudget,OutputBudget,Cancelled,FellOff,Terminal}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Status{Ready,Running,Exited(i32),Failed(Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Snapshot{pub pc:usize,pub steps:u64,pub registers:[u32;8],pub status:Status}
pub struct Machine{code:Vec<Instruction>,memory:Vec<u8>,output:Vec<u8>,limits:Limits,state:Snapshot,cancel:Cancellation}
impl Machine{
    pub fn open(code:&[Instruction],limits:Limits,cancel:Cancellation)->Result<Self,Error>{
        if limits.memory==0||limits.memory>MAX_MEMORY||limits.output==0||limits.output>MAX_OUTPUT||limits.steps==0||limits.steps>MAX_STEPS{return Err(Error::Limits)}
        if code.is_empty()||code.len()>MAX_CODE{return Err(Error::Code)}
        let reg=|n:u8|if n<8{Ok(())}else{Err(Error::Register)};
        let address=|n:u32|if u64::from(n)+4<=limits.memory as u64{Ok(())}else{Err(Error::Address)};
        let target=|n:u16|if usize::from(n)<code.len(){Ok(())}else{Err(Error::Target)};
        for &i in code{
            match i{
                Instruction::Set{reg:r,..}|Instruction::Emit{reg:r}=>reg(r)?,
                Instruction::Add{dst,src}=>{reg(dst)?;reg(src)?;}
                Instruction::Load{reg:r,offset}|Instruction::Store{reg:r,offset}=>{reg(r)?;address(offset)?;}
                Instruction::Jump{target:t}=>target(t)?,
                Instruction::JumpNonzero{reg:r,target:t}=>{reg(r)?;target(t)?;}
                Instruction::Halt{..}=>{}
            }
        }
        Ok(Self{code:code.to_vec(),memory:vec![0;limits.memory],output:Vec::new(),limits,
            state:Snapshot{pc:0,steps:0,registers:[0;8],status:Status::Ready},cancel})
    }
    pub fn snapshot(&self)->Snapshot{self.state}
    pub fn output(&self)->&[u8]{&self.output}
    pub(crate) fn memory_len(&self)->usize{self.memory.len()}
    pub(crate) fn memory_window(&self,offset:usize,length:usize)->Option<&[u8]>{self.memory.get(offset..offset.checked_add(length)?)}
    fn fail(&mut self,e:Error)->Result<Snapshot,Error>{self.state.status=Status::Failed(e);Err(e)}
    pub fn step(&mut self)->Result<Snapshot,Error>{
        if matches!(self.state.status,Status::Exited(_)|Status::Failed(_)){return Err(Error::Terminal)}
        if self.cancel.is_cancelled(){return self.fail(Error::Cancelled)}
        if self.state.steps>=self.limits.steps{return self.fail(Error::StepBudget)}
        let Some(&i)=self.code.get(self.state.pc)else{return self.fail(Error::FellOff)};
        if matches!(i,Instruction::Emit{..})&&self.output.len()>=self.limits.output{return self.fail(Error::OutputBudget)}
        self.state.status=Status::Running;self.state.steps+=1;self.state.pc+=1;
        let r=&mut self.state.registers;
        match i{
            Instruction::Set{reg,value}=>r[reg as usize]=value,
            Instruction::Add{dst,src}=>r[dst as usize]=r[dst as usize].wrapping_add(r[src as usize]),
            Instruction::Load{reg,offset}=>{let a=offset as usize;r[reg as usize]=u32::from_le_bytes(self.memory[a..a+4].try_into().unwrap());}
            Instruction::Store{reg,offset}=>{let a=offset as usize;self.memory[a..a+4].copy_from_slice(&r[reg as usize].to_le_bytes());}
            Instruction::Emit{reg}=>self.output.push(r[reg as usize] as u8),
            Instruction::Jump{target}=>self.state.pc=usize::from(target),
            Instruction::JumpNonzero{reg,target}=>{if r[reg as usize]!=0{self.state.pc=usize::from(target)}}
            Instruction::Halt{code}=>self.state.status=Status::Exited(code),
        }
        Ok(self.state)
    }
    pub fn run(&mut self)->Result<Snapshot,Error>{
        loop{let s=self.step()?;if matches!(s.status,Status::Exited(_)){return Ok(s)}}
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn limits()->Limits{Limits{memory:32,output:8,steps:16}}
    #[test]fn actual_fixture_execution_produces_marker(){
        use Instruction::*;
        let code=[Set{reg:0,value:79},Emit{reg:0},Set{reg:0,value:75},Emit{reg:0},Halt{code:0}];
        let mut m=Machine::open(&code,limits(),Cancellation::default()).unwrap();
        assert_eq!(m.run().unwrap().status,Status::Exited(0));assert_eq!(m.output(),b"OK");assert_eq!(m.snapshot().steps,5);
    }
    #[test]fn private_memory_and_register_arithmetic(){
        use Instruction::*;
        let code=[Set{reg:0,value:u32::MAX},Set{reg:1,value:2},Add{dst:0,src:1},Store{reg:0,offset:28},Load{reg:2,offset:28},Halt{code:7}];
        let mut a=Machine::open(&code,limits(),Cancellation::default()).unwrap();
        assert_eq!(a.run().unwrap().registers[2],1);
        let mut b=Machine::open(&[Load{reg:2,offset:28},Halt{code:0}],limits(),Cancellation::default()).unwrap();
        assert_eq!(b.run().unwrap().registers[2],0);
    }
    #[test]fn infinite_jump_stops_at_step_budget(){
        let mut m=Machine::open(&[Instruction::Jump{target:0}],limits(),Cancellation::default()).unwrap();
        assert_eq!(m.run(),Err(Error::StepBudget));assert_eq!(m.snapshot().steps,16);
        assert_eq!(m.snapshot().status,Status::Failed(Error::StepBudget));
    }
    #[test]fn cancellation_between_steps(){
        let c=Cancellation::default();let mut m=Machine::open(&[Instruction::Jump{target:0}],limits(),c.clone()).unwrap();
        m.step().unwrap();c.cancel();assert_eq!(m.step(),Err(Error::Cancelled));assert_eq!(m.snapshot().steps,1);
    }
    #[test]fn output_bound_is_exact_and_failure_is_terminal(){
        let mut m=Machine::open(&[Instruction::Emit{reg:0},Instruction::Jump{target:0}],Limits{output:1,..limits()},Cancellation::default()).unwrap();
        assert_eq!(m.run(),Err(Error::OutputBudget));assert_eq!(m.output(),&[0]);assert_eq!(m.step(),Err(Error::Terminal));
    }
    #[test]fn rejects_out_of_bounds_code_before_execution(){
        use Instruction::*;
        for (i,e) in [(Set{reg:8,value:0},Error::Register),(Load{reg:0,offset:29},Error::Address),(Store{reg:0,offset:u32::MAX},Error::Address),(Jump{target:1},Error::Target)]{
            assert!(matches!(Machine::open(&[i],limits(),Cancellation::default()),Err(x) if x==e));
        }
    }
    #[test]fn conditional_branch_and_immutable_terminal(){
        use Instruction::*;
        let code=[Set{reg:0,value:1},JumpNonzero{reg:0,target:3},Halt{code:9},Halt{code:0}];
        let mut m=Machine::open(&code,limits(),Cancellation::default()).unwrap();
        let s=m.run().unwrap();assert_eq!(s.status,Status::Exited(0));assert_eq!(s.steps,3);
        assert_eq!(m.step(),Err(Error::Terminal));assert_eq!(m.snapshot(),s);
    }
    #[test]fn falloff_and_invalid_limits(){
        assert!(matches!(Machine::open(&[],limits(),Cancellation::default()),Err(Error::Code)));
        assert!(matches!(Machine::open(&[Instruction::Halt{code:0}],Limits{memory:MAX_MEMORY+1,..limits()},Cancellation::default()),Err(Error::Limits)));
        let mut m=Machine::open(&[Instruction::Set{reg:0,value:1}],limits(),Cancellation::default()).unwrap();
        assert_eq!(m.run(),Err(Error::FellOff));assert_eq!(m.snapshot().steps,1);
    }
}
