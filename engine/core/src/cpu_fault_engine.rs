//! 123G: typed laboratory faults and explicit stop/resume boundaries.
//! These are emulator reports, NOT architectural exceptions, trap vectors,
//! privilege transitions, interrupts, or delivery to a guest operating system.
//! Unsupported semantics must never be reported as a CPU hardware exception.
use crate::{cpu_state as cpu,cpu_address_space as mem,cpu_instruction_execution as exec,
    instruction_route::Architecture,thumb_decode as thumb};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Category{Request,InstructionFetch,Unsupported,Decode,StateBoundary,Internal}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Recovery{ExplicitRetry,Terminal}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Fault{
    pub attempt:u64,pub committed_steps:u64,pub architecture:Architecture,
    pub pc:u64,pub requested_length:usize,pub category:Category,pub recovery:Recovery,
    pub cause:exec::Error,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Commit{pub attempt:u64,pub committed_steps:u64,pub receipt:exec::Receipt}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StepError{Fault(Fault),Latched(Fault),CounterOverflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ResumeError{NoFault,Stale,Terminal}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum OpenError{Architecture}
pub struct Engine{
    state:cpu::Cpu,memory:mem::AddressSpace,attempts:u64,committed:u64,fault:Option<Fault>,
}
fn classify(e:exec::Error)->(Category,Recovery){
    use Category::*;use Recovery::*;
    match e{
        exec::Error::Length=>(Request,ExplicitRetry),
        exec::Error::Architecture=>(Internal,Terminal),
        exec::Error::Memory(cause)=>match cause{
            mem::Error::Unmapped|mem::Error::CrossRegion|mem::Error::Permission(mem::Access::Execute)|
            mem::Error::Address|mem::Error::Overflow=>(InstructionFetch,ExplicitRetry),
            _=>(Internal,Terminal),
        },
        exec::Error::Unsupported=>(Unsupported,ExplicitRetry),
        exec::Error::Decode=>(Decode,ExplicitRetry),
        exec::Error::State(cpu::Error::Address|cpu::Error::Alignment|cpu::Error::Overflow)=>(StateBoundary,ExplicitRetry),
        exec::Error::State(_)|exec::Error::Invariant|exec::Error::Evaluation(_)=>(Internal,Terminal),
    }
}
impl Engine{
    pub fn open(state:cpu::Cpu,memory:mem::AddressSpace)->Result<Self,OpenError>{
        if state.architecture()!=memory.architecture(){return Err(OpenError::Architecture)}
        Ok(Self{state,memory,attempts:0,committed:0,fault:None})
    }
    pub fn state(&self)->&cpu::Cpu{&self.state}
    pub fn memory(&self)->&mem::AddressSpace{&self.memory}
    pub fn attempts(&self)->u64{self.attempts}
    pub fn committed_steps(&self)->u64{self.committed}
    pub fn fault(&self)->Option<Fault>{self.fault}
    /// Internal checkpoint restoration preserves the observation counters
    /// and never clears a latched fault. Memory remains owned and immutable.
    pub(crate) fn restore_cpu(&mut self,state:&cpu::Cpu)->bool{
        if self.fault.is_some()||state.architecture()!=self.state.architecture(){return false}
        self.state=state.clone();true
    }
    /// Attempts and commits are distinct. A failed instruction never
    /// advances the committed count. Repeated calls while stopped return
    /// the same report without executing or allocating a new attempt.
    pub fn step(&mut self,length:usize,context:Option<thumb::Context>)->Result<Commit,StepError>{
        if let Some(f)=self.fault{return Err(StepError::Latched(f))}
        let attempt=self.attempts.checked_add(1).ok_or(StepError::CounterOverflow)?;
        let committed=self.committed.checked_add(1).ok_or(StepError::CounterOverflow)?;
        let pc=self.state.pc();let arch=self.state.architecture();
        let result=exec::step_with_context(&mut self.state,&self.memory,length,context);
        self.attempts=attempt;
        match result{
            Ok(receipt)=>{
                self.committed=committed;
                Ok(Commit{attempt,committed_steps:committed,receipt})
            }
            Err(cause)=>{
                let (category,recovery)=classify(cause);
                let f=Fault{attempt,committed_steps:self.committed,architecture:arch,pc,requested_length:length,category,recovery,cause};
                self.fault=Some(f);Err(StepError::Fault(f))
            }
        }
    }
    /// Explicit acknowledgement of the exact stopped attempt. Does not
    /// change registers, PC, permissions, instruction bytes, or flags.
    /// Retry may fail again. Internal invariant failures remain latched.
    pub fn acknowledge(&mut self,attempt:u64)->Result<(),ResumeError>{
        let f=self.fault.ok_or(ResumeError::NoFault)?;
        if attempt!=f.attempt{return Err(ResumeError::Stale)}
        if f.recovery==Recovery::Terminal{return Err(ResumeError::Terminal)}
        self.fault=None;Ok(())
    }
    /// Recover owned state for inspection/reconfiguration outside this
    /// engine. Starting a new engine is a new observation history.
    pub fn into_parts(self)->(cpu::Cpu,mem::AddressSpace){(self.state,self.memory)}
}
#[cfg(test)]
mod tests{
    use super::*;
    use Architecture as A;
    const RX:mem::Permissions=mem::Permissions{read:true,write:false,execute:true};
    const RW:mem::Permissions=mem::Permissions{read:true,write:true,execute:false};
    fn memory(a:A)->mem::AddressSpace{mem::AddressSpace::new(a,mem::Limits{regions:4,bytes:64}).unwrap()}
    fn engine(a:A,bytes:&[u8],p:mem::Permissions)->Engine{
        let mut m=memory(a);m.map_bytes(0x1000,bytes,p).unwrap();
        Engine::open(cpu::Cpu::new(a,0x1000).unwrap(),m).unwrap()
    }
    fn fault(result:Result<Commit,StepError>)->Fault{
        match result{Err(StepError::Fault(f))=>f,_=>panic!("expected new fault")}
    }
    #[test]fn unsupported_is_not_hardware_exception_and_state_is_preserved(){
        let mut e=engine(A::X64,&[0x90,0x01,0xd8],RX);
        let c=e.step(1,None).unwrap();assert_eq!(c.committed_steps,1);
        let before=e.state().clone();
        let f=fault(e.step(2,None));
        assert_eq!(f.category,Category::Unsupported);assert_eq!(f.cause,exec::Error::Unsupported);
        assert_eq!(f.pc,0x1001);assert_eq!(f.attempt,2);assert_eq!(f.committed_steps,1);
        assert_eq!(*e.state(),before);assert_eq!(e.step(2,None),Err(StepError::Latched(f)));
        assert_eq!(e.attempts(),2);assert_eq!(e.committed_steps(),1);
    }
    #[test]fn malformed_extent_requires_explicit_acknowledgement_before_retry(){
        let mut e=engine(A::X86,&[0xb8,1,2,3,4],RX);
        let f=fault(e.step(0,None));assert_eq!(f.category,Category::Request);
        assert_eq!(e.acknowledge(2),Err(ResumeError::Stale));
        assert_eq!(e.step(5,None),Err(StepError::Latched(f)));
        e.acknowledge(f.attempt).unwrap();let c=e.step(5,None).unwrap();
        assert_eq!((c.attempt,c.committed_steps),(2,1));assert_eq!(e.state().pc(),0x1005);
        assert_eq!(e.acknowledge(1),Err(ResumeError::NoFault));
    }
    #[test]fn fetch_permission_violation_is_exact_and_nonmutating(){
        let mut e=engine(A::A64,&[0x1f,0x20,0x03,0xd5],RW);
        let before=e.state().clone();
        let f=fault(e.step(4,None));assert_eq!(f.category,Category::InstructionFetch);
        assert_eq!(f.cause,exec::Error::Memory(mem::Error::Permission(mem::Access::Execute)));
        assert_eq!(*e.state(),before);assert_eq!(e.memory().regions()[0].permissions,RW);
        e.acknowledge(f.attempt).unwrap();let f2=fault(e.step(4,None));
        assert_eq!(f2.attempt,2);assert_eq!(f2.committed_steps,0);
    }
    #[test]fn unmapped_and_cross_region_fetches_distinguished(){
        let m=memory(A::X86);
        let mut e=Engine::open(cpu::Cpu::new(A::X86,0).unwrap(),m).unwrap();
        assert_eq!(fault(e.step(1,None)).cause,exec::Error::Memory(mem::Error::Unmapped));
        let mut e=engine(A::X64,&[0xb8,1],RX);
        assert_eq!(fault(e.step(5,None)).cause,exec::Error::Memory(mem::Error::CrossRegion));
    }
    #[test]fn missing_thumb_context_requires_explicit_retry(){
        let mut e=engine(A::Thumb,&[0,0xbf],RX);
        let f=fault(e.step(2,None));assert_eq!(f.category,Category::Unsupported);
        e.acknowledge(f.attempt).unwrap();
        let c=e.step(2,Some(thumb::Context::outside(0x1000))).unwrap();
        assert_eq!(c.committed_steps,1);assert_eq!(e.state().pc(),0x1002);
    }
    #[test]fn internal_failures_cannot_be_acknowledged(){
        let mut e=engine(A::X86,&[0x90],RX);
        for cause in [exec::Error::Invariant,exec::Error::Evaluation(crate::ir_eval::Error::Budget),exec::Error::Architecture]{
            let (category,recovery)=classify(cause);
            assert_eq!((category,recovery),(Category::Internal,Recovery::Terminal));
            // Explicit synthetic internal report tests the latch only.
            let f=Fault{attempt:1,committed_steps:0,architecture:A::X86,pc:0x1000,requested_length:1,category,recovery,cause};
            e.fault=Some(f);assert_eq!(e.acknowledge(1),Err(ResumeError::Terminal));
            assert_eq!(e.step(1,None),Err(StepError::Latched(f)));
        }
    }
    #[test]fn overflow_prevents_execution_and_new_attempt(){
        let mut e=engine(A::X86,&[0x90],RX);e.attempts=u64::MAX;
        assert_eq!(e.step(1,None),Err(StepError::CounterOverflow));assert_eq!(e.state().pc(),0x1000);
        assert_eq!(e.committed_steps(),0);assert_eq!(e.fault(),None);
    }
    #[test]fn architecture_mismatch_and_owned_reconfiguration(){
        assert!(matches!(Engine::open(cpu::Cpu::new(A::X86,0).unwrap(),memory(A::A64)),Err(OpenError::Architecture)));
        let mut e=engine(A::X86,&[0x90],RW);fault(e.step(1,None));
        let (state,mut mem)=e.into_parts();mem.protect(0x1000,RX).unwrap();
        let mut rebuilt=Engine::open(state,mem).unwrap();assert_eq!(rebuilt.attempts(),0);
        assert_eq!(rebuilt.step(1,None).unwrap().receipt.next_address,0x1001);
    }
    #[test]fn state_boundary_does_not_commit_registers(){
        let mut m=memory(A::X86);let pc=u32::MAX as u64-4;
        m.map_bytes(pc,&[0xb8,1,0,0,0],RX).unwrap();
        let c=cpu::Cpu::new(A::X86,pc).unwrap();let before=c.clone();let mut e=Engine::open(c,m).unwrap();
        let f=fault(e.step(5,None));assert!(matches!(f.category,Category::Decode|Category::StateBoundary));
        assert_eq!(*e.state(),before);assert_eq!(e.committed_steps(),0);
    }
}
