//! Experimental runtime lifecycle reducer. Provider messages are DECLARATIONS,
//! never trusted observations. No process creation, killing, clock, or OS
//! enforcement occurs here. A stop request is not a termination receipt.
use crate::runtime_admission as admission;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StopReason{Cancelled,Deadline,GrantExpired}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum State{
    Admitted,Starting,DeclaredRunning,StopRequested{reason:StopReason,started:bool},
    DeclaredExited{code:i32},DeclaredFailed{code:u32},DeclaredStopped{reason:StopReason},
    AbandonedBeforeStart,
}
impl State{
    pub fn terminal(self)->bool{matches!(self,Self::DeclaredExited{..}|Self::DeclaredFailed{..}|Self::DeclaredStopped{..}|Self::AbandonedBeforeStart)}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Identity,Time,Expired,State,Sequence,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Binding{pub session:u64,pub artifact:admission::Identity,pub provider:u64,pub capability_revision:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Report{Started,StartFailed{code:u32},Exited{code:i32},Failed{code:u32},Stopped}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Message{pub binding:Binding,pub sequence:u64,pub at_ms:u64,pub report:Report}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Action{None,RequestStart,RequestStop(StopReason)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Snapshot{pub binding:Binding,pub state:State,pub last_ms:u64,pub next_sequence:u64,pub deadline_ms:Option<u64>}
pub struct Session{plan:admission::Plan,snapshot:Snapshot}
impl Session{
    /// Caller uses one monotonic logical millisecond domain for grants,
    /// session commands and provider declarations. Clock trust is external.
    pub fn open(id:u64,plan:admission::Plan,now_ms:u64)->Result<Self,Error>{
        if id==0{return Err(Error::Identity)}
        if now_ms<plan.admitted_at(){return Err(Error::Time)}
        if now_ms>=plan.expires(){return Err(Error::Expired)}
        let t=plan.target();
        let binding=Binding{session:id,artifact:plan.artifact(),provider:t.provider,capability_revision:t.capability_revision};
        Ok(Self{plan,snapshot:Snapshot{binding,state:State::Admitted,last_ms:now_ms,next_sequence:1,deadline_ms:None}})
    }
    pub fn snapshot(&self)->Snapshot{self.snapshot}
    fn check_time(&self,now:u64)->Result<(),Error>{if now<self.snapshot.last_ms{Err(Error::Time)}else{Ok(())}}
    pub fn start(&mut self,now:u64)->Result<Action,Error>{
        self.check_time(now)?;
        if self.snapshot.state!=State::Admitted{return Err(Error::State)}
        if now>=self.plan.expires(){return Err(Error::Expired)}
        let deadline=now.checked_add(self.plan.policy().limits.wall_ms).ok_or(Error::Overflow)?;
        self.snapshot.deadline_ms=Some(deadline);self.snapshot.state=State::Starting;self.snapshot.last_ms=now;
        Ok(Action::RequestStart)
    }
    fn stop(&mut self,now:u64,reason:StopReason)->Result<Action,Error>{
        self.check_time(now)?;
        let next=match self.snapshot.state{
            State::Admitted=>State::AbandonedBeforeStart,
            State::Starting=>State::StopRequested{reason,started:false},
            State::DeclaredRunning=>State::StopRequested{reason,started:true},
            _=>return Err(Error::State),
        };
        self.snapshot.state=next;self.snapshot.last_ms=now;
        Ok(if next==State::AbandonedBeforeStart{Action::None}else{Action::RequestStop(reason)})
    }
    pub fn cancel(&mut self,now:u64)->Result<Action,Error>{self.stop(now,StopReason::Cancelled)}
    /// Timer admission is a request only. No terminal state until an
    /// explicit provider declaration; absence of a receipt stays pending.
    pub fn tick(&mut self,now:u64)->Result<Action,Error>{
        self.check_time(now)?;
        if self.snapshot.state.terminal(){return Err(Error::State)}
        if matches!(self.snapshot.state,State::StopRequested{..}){self.snapshot.last_ms=now;return Ok(Action::None)}
        if now>=self.plan.expires(){return self.stop(now,StopReason::GrantExpired)}
        if self.snapshot.deadline_ms.is_some_and(|d|now>=d){return self.stop(now,StopReason::Deadline)}
        self.snapshot.last_ms=now;Ok(Action::None)
    }
    pub fn accept(&mut self,m:Message)->Result<Snapshot,Error>{
        if m.binding!=self.snapshot.binding{return Err(Error::Identity)}
        if m.sequence!=self.snapshot.next_sequence{return Err(Error::Sequence)}
        self.check_time(m.at_ms)?;
        let next_seq=m.sequence.checked_add(1).ok_or(Error::Overflow)?;
        use State::*;
        let next=match (self.snapshot.state,m.report){
            (Starting,Report::Started)=>DeclaredRunning,
            (Starting,Report::StartFailed{code})=>DeclaredFailed{code},
            (DeclaredRunning,Report::Exited{code})=>DeclaredExited{code},
            (DeclaredRunning,Report::Failed{code})=>DeclaredFailed{code},
            (StopRequested{reason,started:false},Report::Started)=>StopRequested{reason,started:true},
            (StopRequested{started:false,..},Report::StartFailed{code})=>DeclaredFailed{code},
            (StopRequested{started:true,..},Report::Exited{code})=>DeclaredExited{code},
            (StopRequested{started:true,..},Report::Failed{code})=>DeclaredFailed{code},
            (StopRequested{reason,..},Report::Stopped)=>DeclaredStopped{reason},
            _=>return Err(Error::State),
        };
        // Do not accept a late start as ordinary running. A tick must first
        // request termination; subsequent late-start declaration stays pending.
        if next==DeclaredRunning&&(m.at_ms>=self.plan.expires()||self.snapshot.deadline_ms.is_some_and(|d|m.at_ms>=d)){return Err(Error::Expired)}
        self.snapshot.state=next;self.snapshot.last_ms=m.at_ms;self.snapshot.next_sequence=next_seq;
        Ok(self.snapshot)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use admission::*;
    fn plan()->Plan{
        let mut b=vec![0;0x400];b[..2].copy_from_slice(b"MZ");b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        fn w(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
        fn d(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
        w(&mut b,0x84,0x8664);w(&mut b,0x86,1);w(&mut b,0x94,240);w(&mut b,0x96,2);
        let o=0x98;w(&mut b,o,0x20b);d(&mut b,o+16,0x1000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x2000);d(&mut b,o+60,0x200);d(&mut b,o+108,16);
        let s=o+240;b[s..s+5].copy_from_slice(b".text");d(&mut b,s+8,1);d(&mut b,s+12,0x1000);
        d(&mut b,s+16,0x200);d(&mut b,s+20,0x200);d(&mut b,s+36,0x60000020);b[0x200]=0xc3;
        let a=Artifact::inspect(&b,1).unwrap();
        let limits=Limits{wall_ms:100,cpu_ms:50,memory_bytes:65536,output_bytes:4096,io_bytes:4096,processes:1};
        let t=Target{tuple:a.tuple(),provider:1,capability_revision:3,project:2};
        let g=Grant{granted:true,revoked:false,project:2,artifact:a.identity(),provider:1,operation:Operation::Execute,valid_from:1,valid_until:500,maximum:limits};
        let p=Policy{limits,network:false,host_files:false,host_credentials:false,privileged:false};
        let v=Provider{id:1,revision:3,ready:true,isolated:true,enforces_limits:true,network_blocked:true,host_files_blocked:true,credentials_blocked:true,privilege_blocked:true,maximum:limits,tuples:vec![a.tuple()]};
        let Verdict::Planned(p)=admit(&a,t,g,p,&v,10)else{panic!("plan")};p
    }
    fn session()->Session{Session::open(7,plan(),10).unwrap()}
    fn msg(s:&Session,at_ms:u64,report:Report)->Message{let q=s.snapshot();Message{binding:q.binding,sequence:q.next_sequence,at_ms,report}}
    #[test]fn ordered_declarations_and_terminal_immutability(){
        let mut s=session();assert_eq!(s.start(11),Ok(Action::RequestStart));
        assert_eq!(s.snapshot().state,State::Starting);
        s.accept(msg(&s,12,Report::Started)).unwrap();
        assert_eq!(s.snapshot().state,State::DeclaredRunning);
        s.accept(msg(&s,13,Report::Exited{code:0})).unwrap();
        let before=s.snapshot();assert_eq!(s.cancel(14),Err(Error::State));
        assert_eq!(s.accept(msg(&s,14,Report::Started)),Err(Error::State));assert_eq!(s.snapshot(),before);
    }
    #[test]fn no_start_report_before_request(){
        let mut s=session();let before=s.snapshot();assert_eq!(s.accept(msg(&s,11,Report::Started)),Err(Error::State));assert_eq!(s.snapshot(),before);
    }
    #[test]fn cancel_before_start_is_local_only(){
        let mut s=session();assert_eq!(s.cancel(11),Ok(Action::None));assert_eq!(s.snapshot().state,State::AbandonedBeforeStart);
    }
    #[test]fn cancel_during_start_handles_late_start_without_running(){
        let mut s=session();s.start(11).unwrap();assert_eq!(s.cancel(12),Ok(Action::RequestStop(StopReason::Cancelled)));
        s.accept(msg(&s,13,Report::Started)).unwrap();assert_eq!(s.snapshot().state,State::StopRequested{reason:StopReason::Cancelled,started:true});
        s.accept(msg(&s,14,Report::Stopped)).unwrap();assert_eq!(s.snapshot().state,State::DeclaredStopped{reason:StopReason::Cancelled});
    }
    #[test]fn deadline_requests_stop_not_exit(){
        let mut s=session();s.start(11).unwrap();assert_eq!(s.tick(110),Ok(Action::None));
        assert_eq!(s.tick(111),Ok(Action::RequestStop(StopReason::Deadline)));
        assert_eq!(s.tick(120),Ok(Action::None));assert!(!s.snapshot().state.terminal());
    }
    #[test]fn cannot_open_before_admission_time(){
        assert!(matches!(Session::open(7,plan(),9),Err(Error::Time)));
        assert!(Session::open(7,plan(),10).is_ok());
    }
    #[test]fn expiry_and_late_start_fail_closed(){
        let mut s=Session::open(7,plan(),490).unwrap();s.start(491).unwrap();
        let before=s.snapshot();assert_eq!(s.accept(msg(&s,500,Report::Started)),Err(Error::Expired));assert_eq!(s.snapshot(),before);
        assert_eq!(s.tick(500),Ok(Action::RequestStop(StopReason::GrantExpired)));
        assert!(matches!(Session::open(7,plan(),500),Err(Error::Expired)));
    }
    #[test]fn wrong_binding_sequence_and_time_do_not_mutate(){
        let mut s=session();s.start(11).unwrap();let before=s.snapshot();let m=msg(&s,12,Report::Started);
        assert_eq!(s.accept(Message{binding:Binding{session:8,..m.binding},..m}),Err(Error::Identity));
        assert_eq!(s.accept(Message{sequence:2,..m}),Err(Error::Sequence));
        assert_eq!(s.accept(Message{at_ms:10,..m}),Err(Error::Time));assert_eq!(s.snapshot(),before);
        s.accept(m).unwrap();assert_eq!(s.accept(m),Err(Error::Sequence));
    }
    #[test]fn failed_start_and_exit_without_start_are_distinct(){
        let mut s=session();s.start(11).unwrap();assert_eq!(s.accept(msg(&s,12,Report::Exited{code:0})),Err(Error::State));
        s.accept(msg(&s,12,Report::StartFailed{code:9})).unwrap();assert_eq!(s.snapshot().state,State::DeclaredFailed{code:9});
    }
}
