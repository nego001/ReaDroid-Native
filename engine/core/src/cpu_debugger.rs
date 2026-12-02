//! 123H: cooperative local debugger over the restricted CPU fault engine.
//! Breakpoints are metadata, not patched code or native debug registers.
//! A caller supplies a bounded, contiguous fixture instruction layout;
//! these are declared boundaries, not proof of an arbitrary binary's code.
//! Only the underlying executor can commit an instruction.
use crate::{cpu_fault_engine as fault,cpu_state as cpu,cpu_address_space as mem,
    cpu_instruction_execution as exec,instruction_route::Architecture as A,thumb_decode as thumb,Cancellation};
use std::collections::{BTreeMap,BTreeSet};
pub const MAX_LAYOUT:usize=4096;
pub const MAX_BREAKPOINTS:usize=128;
pub const MAX_QUANTUM:usize=1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Layout,Boundary,Capacity,Quantum,ThumbContext,Resume(fault::ResumeError)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stop{Breakpoint{pc:u64},End{pc:u64},Quantum,Cancelled,Fault(fault::StepError),Boundary{pc:u64}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Report{pub stop:Stop,pub executed:usize,pub pc:u64,pub committed:u64}
pub struct Debugger{
    engine:fault::Engine,layout:BTreeMap<u64,usize>,end:u64,breakpoints:BTreeSet<u64>,cancel:Cancellation,
    thumb_outside:bool,
}
impl Debugger{
    /// The fixture layout is contiguous and owned. Thumb entry must be
    /// explicitly outside IT at the current PC; supported instructions
    /// never enter IT or branch, so this context can be carried forward.
    pub fn open(engine:fault::Engine,lengths:&[usize],entry:Option<thumb::Context>,cancel:Cancellation)->Result<Self,Error>{
        if lengths.is_empty()||lengths.len()>MAX_LAYOUT{return Err(Error::Layout)}
        let arch=engine.state().architecture();
        let mut pc=engine.state().pc();
        let thumb_outside=match (arch,entry){
            (A::Thumb,Some(c)) if u64::from(c.next_address())==pc&&c.pending_condition().is_none()=>true,
            (A::Thumb,_)|(_,Some(_))=>return Err(Error::ThumbContext),
            _=>false,
        };
        let mut layout=BTreeMap::new();
        for &len in lengths{
            let valid=match arch{A::A32|A::A64=>len==4,A::Thumb=>matches!(len,2|4),_=>len>0&&len<=exec::MAX_INSTRUCTION};
            if !valid{return Err(Error::Layout)}
            // Validate executable extent without claiming semantic support.
            engine.memory().fetch(pc,len).map_err(|_|Error::Layout)?;
            layout.insert(pc,len);
            pc=pc.checked_add(len as u64).ok_or(Error::Layout)?;
            cpu::Cpu::validate_pc(arch,pc).map_err(|_|Error::Layout)?;
        }
        Ok(Self{engine,layout,end:pc,breakpoints:BTreeSet::new(),cancel,thumb_outside})
    }
    pub fn state(&self)->&cpu::Cpu{self.engine.state()}
    pub fn memory(&self)->&mem::AddressSpace{self.engine.memory()}
    pub fn fault(&self)->Option<fault::Fault>{self.engine.fault()}
    pub fn committed(&self)->u64{self.engine.committed_steps()}
    pub fn attempts(&self)->u64{self.engine.attempts()}
    pub(crate) fn cancelled(&self)->bool{self.cancel.is_cancelled()}
    /// Only local checkpoint code can use this. The immutable address
    /// space, layout, breakpoints and cancellation token stay unchanged.
    pub(crate) fn restore_cpu(&mut self,state:&cpu::Cpu)->bool{
        if self.cancelled()||!(state.pc()==self.end||self.layout.contains_key(&state.pc())){return false}
        self.engine.restore_cpu(state)
    }
    pub fn breakpoints(&self)->Vec<u64>{self.breakpoints.iter().copied().collect()}
    pub fn add_breakpoint(&mut self,pc:u64)->Result<bool,Error>{
        if !self.layout.contains_key(&pc){return Err(Error::Boundary)}
        if self.breakpoints.contains(&pc){return Ok(false)}
        if self.breakpoints.len()>=MAX_BREAKPOINTS{return Err(Error::Capacity)}
        Ok(self.breakpoints.insert(pc))
    }
    pub fn remove_breakpoint(&mut self,pc:u64)->bool{self.breakpoints.remove(&pc)}
    pub fn acknowledge_fault(&mut self,attempt:u64)->Result<(),Error>{
        self.engine.acknowledge(attempt).map_err(Error::Resume)
    }
    fn report(&self,stop:Stop,executed:usize)->Report{
        Report{stop,executed,pc:self.state().pc(),committed:self.committed()}
    }
    fn stop_before(&self,check_breakpoint:bool)->Option<Stop>{
        if let Some(f)=self.engine.fault(){return Some(Stop::Fault(fault::StepError::Latched(f)))}
        if self.cancel.is_cancelled(){return Some(Stop::Cancelled)}
        let pc=self.state().pc();
        if pc==self.end{return Some(Stop::End{pc})}
        if !self.layout.contains_key(&pc){return Some(Stop::Boundary{pc})}
        if check_breakpoint&&self.breakpoints.contains(&pc){return Some(Stop::Breakpoint{pc})}
        None
    }
    fn execute_one(&mut self)->Result<(),Stop>{
        let pc=self.state().pc();
        let len=*self.layout.get(&pc).ok_or(Stop::Boundary{pc})?;
        let context=if self.thumb_outside{
            let address=u32::try_from(pc).map_err(|_|Stop::Boundary{pc})?;
            Some(thumb::Context::outside(address))
        }else{None};
        self.engine.step(len,context).map(|_|()).map_err(Stop::Fault)
    }
    /// A deliberate single step bypasses only the current metadata
    /// breakpoint; it does not remove it or bypass faults/cancellation.
    pub fn step(&mut self)->Report{
        if let Some(s)=self.stop_before(false){return self.report(s,0)}
        match self.execute_one(){
            Err(s)=>self.report(s,0),
            Ok(())=>self.report(self.stop_before(true).unwrap_or(Stop::Quantum),1),
        }
    }
    /// Continue stops BEFORE a breakpoint. No implicit skip-on-resume.
    /// A caller can explicitly step over that boundary, then continue.
    pub fn run(&mut self,quantum:usize)->Result<Report,Error>{
        if quantum==0||quantum>MAX_QUANTUM{return Err(Error::Quantum)}
        for done in 0..quantum{
            if let Some(s)=self.stop_before(true){return Ok(self.report(s,done))}
            if let Err(s)=self.execute_one(){return Ok(self.report(s,done))}
        }
        Ok(self.report(self.stop_before(true).unwrap_or(Stop::Quantum),quantum))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::register_alias::Storage;
    const RX:mem::Permissions=mem::Permissions{read:true,write:false,execute:true};
    fn make(a:A,bytes:&[u8])->fault::Engine{
        let mut m=mem::AddressSpace::new(a,mem::Limits{regions:4,bytes:8192}).unwrap();
        m.map_bytes(0x1000,bytes,RX).unwrap();
        fault::Engine::open(cpu::Cpu::new(a,0x1000).unwrap(),m).unwrap()
    }
    fn debug(bytes:&[u8],lengths:&[usize])->Debugger{
        Debugger::open(make(A::X64,bytes),lengths,None,Cancellation::default()).unwrap()
    }
    #[test]fn breakpoint_stops_before_commit_and_explicit_step_bypasses(){
        let mut d=debug(&[0xb8,1,0,0,0,0x90,0x90],&[5,1,1]);
        assert_eq!(d.add_breakpoint(0x1005),Ok(true));
        let r=d.run(8).unwrap();assert_eq!(r.stop,Stop::Breakpoint{pc:0x1005});
        assert_eq!(r.executed,1);assert_eq!(d.state().read_storage(Storage::X86(0)),Ok(1));
        assert_eq!(d.run(8).unwrap().executed,0);
        assert_eq!(d.step().executed,1);assert_eq!(d.breakpoints(),vec![0x1005]);
        assert_eq!(d.run(8).unwrap().stop,Stop::End{pc:0x1007});assert_eq!(d.committed(),3);
    }
    #[test]fn metadata_never_changes_code_and_only_declared_boundaries(){
        let bytes=[0xb8,1,0,0,0,0x90];let mut d=debug(&bytes,&[5,1]);
        assert_eq!(d.add_breakpoint(0x1002),Err(Error::Boundary));
        assert_eq!(d.add_breakpoint(0x1006),Err(Error::Boundary));
        assert_eq!(d.add_breakpoint(0x1000),Ok(true));assert_eq!(d.add_breakpoint(0x1000),Ok(false));
        assert_eq!(d.memory().fetch(0x1000,6),Ok(&bytes[..]));
        assert!(d.remove_breakpoint(0x1000));assert!(!d.remove_breakpoint(0x1000));
    }
    #[test]fn bounded_quantum_and_end_are_exact(){
        let mut d=debug(&[0x90;4],&[1;4]);
        assert_eq!(d.run(0),Err(Error::Quantum));assert_eq!(d.run(MAX_QUANTUM+1),Err(Error::Quantum));
        let r=d.run(2).unwrap();assert_eq!(r.stop,Stop::Quantum);assert_eq!(r.executed,2);
        let r=d.run(2).unwrap();assert_eq!(r.stop,Stop::End{pc:0x1004});assert_eq!(r.committed,4);
        assert_eq!(d.step().executed,0);
    }
    #[test]fn unsupported_semantics_latch_at_declared_boundary(){
        let mut d=debug(&[0x90,0x01,0xd8],&[1,2]);let r=d.run(4).unwrap();
        let Stop::Fault(fault::StepError::Fault(f))=r.stop else{panic!("expected fault")};
        assert_eq!(r.executed,1);assert_eq!(f.category,fault::Category::Unsupported);
        assert_eq!(d.step().stop,Stop::Fault(fault::StepError::Latched(f)));
        d.acknowledge_fault(f.attempt).unwrap();
        assert!(matches!(d.step().stop,Stop::Fault(fault::StepError::Fault(_))));assert_eq!(d.committed(),1);
    }
    #[test]fn cancellation_never_bypassed_by_single_step(){
        let c=Cancellation::default();let mut d=Debugger::open(make(A::X64,&[0x90;2]),&[1,1],None,c.clone()).unwrap();
        d.step();c.cancel();let r=d.run(8).unwrap();assert_eq!(r.stop,Stop::Cancelled);assert_eq!(r.executed,0);
        assert_eq!(d.step().stop,Stop::Cancelled);assert_eq!(d.committed(),1);
    }
    #[test]fn breakpoint_capacity_is_bounded(){
        let mut d=debug(&[0x90;129],&[1;129]);
        for i in 0..128{d.add_breakpoint(0x1000+i).unwrap();}
        assert_eq!(d.add_breakpoint(0x1080),Err(Error::Capacity));
        assert_eq!(d.add_breakpoint(0x1000),Ok(false));assert_eq!(d.breakpoints().len(),128);
    }
    #[test]fn layout_must_be_bounded_aligned_and_executable(){
        assert!(matches!(Debugger::open(make(A::X64,&[0x90]),&[],None,Cancellation::default()),Err(Error::Layout)));
        assert!(matches!(Debugger::open(make(A::X64,&[0x90]),&[2],None,Cancellation::default()),Err(Error::Layout)));
        assert!(matches!(Debugger::open(make(A::A64,&[0x1f,0x20,3,0xd5]),&[2,2],None,Cancellation::default()),Err(Error::Layout)));
        assert!(matches!(Debugger::open(make(A::X64,&[0x90]),&[1;MAX_LAYOUT+1],None,Cancellation::default()),Err(Error::Layout)));
    }
    #[test]fn thumb_requires_explicit_inactive_context_and_preserves_it_boundary(){
        assert!(matches!(Debugger::open(make(A::Thumb,&[0,0xbf]),&[2],None,Cancellation::default()),Err(Error::ThumbContext)));
        let mut d=Debugger::open(make(A::Thumb,&[0x40,0xf2,1,0,0,0xbf]),&[4,2],Some(thumb::Context::outside(0x1000)),Cancellation::default()).unwrap();
        d.add_breakpoint(0x1004).unwrap();assert_eq!(d.run(8).unwrap().stop,Stop::Breakpoint{pc:0x1004});
        assert_eq!(d.state().read_storage(Storage::Arm32(0)),Ok(1));
        assert_eq!(d.step().stop,Stop::End{pc:0x1006});
    }
}
