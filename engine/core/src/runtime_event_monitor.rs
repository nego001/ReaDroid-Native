//! 122F experimental event monitoring of actual fixture instruction execution.
//! No external process observation, fabricated provider reports, or wall-clock
//! timing. Sequence describes local observations, not system-wide events.
use crate::{runtime_fixture_machine as fixture,runtime_memory_inspector as memory};
use std::collections::VecDeque;
pub const MAX_EVENTS:usize=4096;
pub const MAX_PAGE:usize=128;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Capacity,Page,Cursor,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Outcome{Advanced,Exited(i32),Failed(fixture::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Event{
    pub sequence:u64,pub before:fixture::Snapshot,pub after:fixture::Snapshot,
    pub changed_registers:u8,pub emitted:Option<u8>,pub outcome:Outcome,
}
#[derive(Debug,PartialEq,Eq)]
pub struct Page{
    pub next_cursor:u64,pub oldest_available:u64,pub next_sequence:u64,
    pub lost:u64,pub events:Vec<Event>,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StepError{Monitor(Error),Machine(fixture::Error)}
pub struct Monitor{
    inspector:memory::Inspector,events:VecDeque<Event>,capacity:usize,next_sequence:u64,
}
impl Monitor{
    pub fn open(inspector:memory::Inspector,capacity:usize)->Result<Self,Error>{
        if capacity==0||capacity>MAX_EVENTS{return Err(Error::Capacity)}
        Ok(Self{inspector,events:VecDeque::with_capacity(capacity),capacity,next_sequence:1})
    }
    pub fn state(&self)->fixture::Snapshot{self.inspector.state()}
    pub fn output(&self)->&[u8]{self.inspector.output()}
    pub fn capture(&mut self,offset:usize,length:usize)->Result<memory::Capture,memory::Error>{self.inspector.capture(offset,length)}
    pub fn compare(&self,a:&memory::Capture,b:&memory::Capture)->Result<memory::Difference,memory::Error>{self.inspector.compare(a,b)}
    pub fn step(&mut self)->Result<fixture::Snapshot,StepError>{
        let before=self.inspector.state();
        if matches!(before.status,fixture::Status::Exited(_)|fixture::Status::Failed(_)){
            return Err(StepError::Machine(fixture::Error::Terminal))
        }
        let next=self.next_sequence.checked_add(1).ok_or(StepError::Monitor(Error::Overflow))?;
        let output_len=self.inspector.output().len();
        let result=self.inspector.step();
        let after=self.inspector.state();
        let outcome=match result{
            Ok(s)=>match s.status{fixture::Status::Exited(code)=>Outcome::Exited(code),_=>Outcome::Advanced},
            Err(e)=>Outcome::Failed(e),
        };
        let changed_registers=before.registers.iter().zip(&after.registers).enumerate()
            .fold(0u8,|mask,(i,(a,b))|if a!=b{mask|(1u8<<i)}else{mask});
        // Each fixture instruction can emit at most one byte.
        let emitted=self.inspector.output().get(output_len).copied();
        let event=Event{sequence:self.next_sequence,before,after,changed_registers,emitted,outcome};
        if self.events.len()==self.capacity{self.events.pop_front();}
        self.events.push_back(event);self.next_sequence=next;
        result.map_err(StepError::Machine)
    }
    pub fn run(&mut self)->Result<fixture::Snapshot,StepError>{
        loop{let s=self.step()?;if matches!(s.status,fixture::Status::Exited(_)){return Ok(s)}}
    }
    /// Cursor is the next sequence requested, starting at 1. Evictions are
    /// reported as an exact lost count relative to that cursor, even if the
    /// reader was disconnected. No destructive reads.
    pub fn page(&self,cursor:u64,limit:usize)->Result<Page,Error>{
        if limit==0||limit>MAX_PAGE{return Err(Error::Page)}
        if cursor==0||cursor>self.next_sequence{return Err(Error::Cursor)}
        let oldest=self.events.front().map_or(self.next_sequence,|e|e.sequence);
        let start=cursor.max(oldest);
        let events=self.events.iter().filter(|e|e.sequence>=start).take(limit).copied().collect::<Vec<_>>();
        let next_cursor=events.last().map_or(start,|e|e.sequence+1);
        Ok(Page{next_cursor,oldest_available:oldest,next_sequence:self.next_sequence,lost:start-cursor,events})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Cancellation;
    use fixture::{Instruction::*,Limits,Machine,Status};
    fn monitor(code:&[fixture::Instruction],capacity:usize,steps:u64,cancel:Cancellation)->Monitor{
        let m=Machine::open(code,Limits{memory:32,output:8,steps},cancel).unwrap();
        Monitor::open(memory::Inspector::open(m,64).unwrap(),capacity).unwrap()
    }
    #[test]fn actual_execution_events_match_output_and_register_changes(){
        let mut m=monitor(&[Set{reg:0,value:79},Emit{reg:0},Halt{code:0}],8,8,Cancellation::default());
        assert_eq!(m.run().unwrap().status,Status::Exited(0));
        let p=m.page(1,8).unwrap();
        assert_eq!(p.events.len(),3);assert_eq!(p.events[0].changed_registers,1);
        assert_eq!(p.events[1].emitted,Some(79));assert_eq!(p.events[2].outcome,Outcome::Exited(0));
        assert_eq!(m.output(),b"O");assert_eq!(p.next_cursor,4);
        for pair in p.events.windows(2){assert_eq!(pair[0].after,pair[1].before);}
    }
    #[test]fn exact_loss_and_nondestructive_paging(){
        let mut m=monitor(&[Set{reg:0,value:1},Set{reg:1,value:2},Set{reg:2,value:3},Halt{code:0}],2,8,Cancellation::default());
        m.run().unwrap();let p=m.page(1,1).unwrap();assert_eq!(p.lost,2);assert_eq!(p.oldest_available,3);
        assert_eq!(p.events[0].sequence,3);assert_eq!(p.next_cursor,4);
        let q=m.page(p.next_cursor,1).unwrap();assert_eq!(q.lost,0);assert_eq!(q.events[0].sequence,4);
        assert!(m.page(q.next_cursor,1).unwrap().events.is_empty());assert_eq!(m.page(1,1).unwrap(),p);
    }
    #[test]fn budget_failure_is_recorded_without_fake_instruction(){
        let mut m=monitor(&[Jump{target:0}],8,2,Cancellation::default());
        assert_eq!(m.run(),Err(StepError::Machine(fixture::Error::StepBudget)));
        let p=m.page(1,8).unwrap();assert_eq!(p.events.len(),3);
        let e=p.events.last().unwrap();assert_eq!(e.outcome,Outcome::Failed(fixture::Error::StepBudget));
        assert_eq!(e.before.steps,2);assert_eq!(e.after.steps,2);
        assert_eq!(m.step(),Err(StepError::Machine(fixture::Error::Terminal)));assert_eq!(m.page(1,8).unwrap(),p);
    }
    #[test]fn cancellation_is_observed_not_claimed_as_instruction(){
        let c=Cancellation::default();let mut m=monitor(&[Jump{target:0}],8,8,c.clone());
        m.step().unwrap();c.cancel();assert_eq!(m.step(),Err(StepError::Machine(fixture::Error::Cancelled)));
        let p=m.page(1,8).unwrap();assert_eq!(p.events[1].outcome,Outcome::Failed(fixture::Error::Cancelled));
        assert_eq!(p.events[1].before.steps,p.events[1].after.steps);
    }
    #[test]fn snapshots_and_events_share_owned_machine(){
        let mut m=monitor(&[Set{reg:0,value:0x12345678},Store{reg:0,offset:0},Halt{code:0}],8,8,Cancellation::default());
        let a=m.capture(0,4).unwrap();m.step().unwrap();m.step().unwrap();let b=m.capture(0,4).unwrap();
        assert_eq!(m.compare(&a,&b).unwrap().changes.len(),4);
        assert_eq!(b.state(),m.page(2,1).unwrap().events[0].after);
    }
    #[test]fn invalid_cursor_and_page_leave_state_unchanged(){
        let mut m=monitor(&[Halt{code:0}],1,1,Cancellation::default());let before=m.state();
        assert_eq!(m.page(0,1),Err(Error::Cursor));assert_eq!(m.page(2,1),Err(Error::Cursor));
        assert_eq!(m.page(1,0),Err(Error::Page));assert_eq!(m.page(1,MAX_PAGE+1),Err(Error::Page));
        assert_eq!(m.state(),before);assert!(m.page(1,1).unwrap().events.is_empty());m.run().unwrap();
        assert_eq!(m.page(1,1).unwrap().events.len(),1);
    }
    #[test]fn capacity_rejected_and_no_terminal_duplication(){
        let make=||memory::Inspector::open(Machine::open(&[Halt{code:0}],Limits{memory:1,output:1,steps:1},Cancellation::default()).unwrap(),1).unwrap();
        assert!(matches!(Monitor::open(make(),0),Err(Error::Capacity)));
        assert!(matches!(Monitor::open(make(),MAX_EVENTS+1),Err(Error::Capacity)));
        let mut m=Monitor::open(make(),1).unwrap();m.run().unwrap();
        assert_eq!(m.run(),Err(StepError::Machine(fixture::Error::Terminal)));assert_eq!(m.page(1,1).unwrap().next_sequence,2);
    }
}
