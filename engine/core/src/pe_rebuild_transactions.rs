//! In-memory, revision-bound transactions over verified PE string rebuilding.
//! Preview is private session state; a ticket is a local correlation counter,
//! not a credential or cross-session authorization. No disk writes or export.
//! Undo/redo restores owned exact snapshots, not inverse binary reconstruction.
use crate::{binary_reconstruction as binary,pe_binary_integrity as integrity,
    pe_resource_rebuilding as rebuild,pe_dependency_preservation as dependencies};
use std::sync::Arc;
pub const MAX_HISTORY:usize=8;
pub const MAX_RETAINED:usize=64*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub history:usize,pub retained_bytes:usize,pub output_bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Budget,Revision,Ticket,Pending,NoPending,EmptyUndo,EmptyRedo,Overflow,Verification(integrity::Error)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct State{pub revision:u64,pub bytes:usize,pub undo:usize,pub redo:usize,pub pending:bool,pub retained_bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Preview{pub ticket:u64,pub base_revision:u64,pub no_op:bool,pub receipt:rebuild::Receipt,pub integrity:integrity::Evidence,pub dependencies:dependencies::Evidence}
struct Pending{preview:Preview,verified:integrity::Verified}
pub struct Session{
    original:Arc<[u8]>,current:Arc<[u8]>,undo:Vec<Arc<[u8]>>,redo:Vec<Arc<[u8]>>,
    pending:Option<Pending>,revision:u64,next_ticket:u64,limits:Limits,
}
impl Session{
    /// Opening owns the input; it does not certify an unedited file.
    pub fn open(source:&[u8],limits:Limits)->Result<Self,Error>{
        if limits.history==0||limits.history>MAX_HISTORY||limits.retained_bytes==0||
            limits.retained_bytes>MAX_RETAINED||limits.output_bytes==0||limits.output_bytes>binary::MAX_OUTPUT{
            return Err(Error::Limits)
        }
        if source.len()>binary::MAX_SOURCE||source.len()>limits.output_bytes||
            source.len().checked_mul(2).ok_or(Error::Overflow)?>limits.retained_bytes{return Err(Error::Budget)}
        let original:Arc<[u8]>=Arc::from(source);
        Ok(Self{current:original.clone(),original,undo:Vec::new(),redo:Vec::new(),pending:None,revision:0,next_ticket:1,limits})
    }
    pub fn original(&self)->&[u8]{&self.original}
    pub fn bytes(&self)->&[u8]{&self.current}
    // Conservative logical byte accounting counts each snapshot reference,
    // even when shared by Arc. Temporary verifier allocations are excluded.
    fn retained(&self)->usize{
        self.original.len()+self.current.len()+self.undo.iter().chain(&self.redo).map(|v|v.len()).sum::<usize>()+
            self.pending.as_ref().map_or(0,|p|p.verified.bytes().len())
    }
    pub fn state(&self)->State{State{revision:self.revision,bytes:self.current.len(),undo:self.undo.len(),redo:self.redo.len(),pending:self.pending.is_some(),retained_bytes:self.retained()}}
    fn require(&self,revision:u64)->Result<(),Error>{if self.revision!=revision{Err(Error::Revision)}else{Ok(())}}
    fn idle(&self)->Result<(),Error>{if self.pending.is_some(){Err(Error::Pending)}else{Ok(())}}
    fn next_revision(&self)->Result<u64,Error>{self.revision.checked_add(1).ok_or(Error::Overflow)}
    pub fn prepare(&mut self,revision:u64,q:&rebuild::Request)->Result<Preview,Error>{
        self.require(revision)?;self.idle()?;
        let next=self.next_ticket.checked_add(1).ok_or(Error::Overflow)?;
        let available=self.limits.retained_bytes.checked_sub(self.retained()).ok_or(Error::Budget)?;
        let verified=integrity::rebuild_verified(&self.current,q,self.limits.output_bytes.min(available)).map_err(Error::Verification)?;
        let no_op=verified.bytes()==self.current.as_ref();
        if !no_op{
            self.next_revision()?;
            if self.undo.len()>=self.limits.history{return Err(Error::Budget)}
        }
        if verified.bytes().len()>available{return Err(Error::Budget)}
        let preview=Preview{ticket:self.next_ticket,base_revision:revision,no_op,receipt:verified.checked().candidate().receipt,
            integrity:verified.integrity,dependencies:verified.checked().evidence};
        self.pending=Some(Pending{preview,verified});self.next_ticket=next;
        Ok(preview)
    }
    fn pending(&self,revision:u64,ticket:u64)->Result<&Pending,Error>{
        self.require(revision)?;
        let p=self.pending.as_ref().ok_or(Error::NoPending)?;
        if p.preview.ticket!=ticket||p.preview.base_revision!=revision{return Err(Error::Ticket)}
        Ok(p)
    }
    pub fn preview_bytes(&self,revision:u64,ticket:u64)->Result<&[u8],Error>{Ok(self.pending(revision,ticket)?.verified.bytes())}
    pub fn discard(&mut self,revision:u64,ticket:u64)->Result<State,Error>{
        self.pending(revision,ticket)?;self.pending=None;Ok(self.state())
    }
    pub fn commit(&mut self,revision:u64,ticket:u64)->Result<State,Error>{
        let no_op=self.pending(revision,ticket)?.preview.no_op;
        if no_op{self.pending=None;return Ok(self.state())}
        let next=self.next_revision()?;
        if self.undo.len()>=self.limits.history{return Err(Error::Budget)}
        let p=self.pending.take().ok_or(Error::NoPending)?;
        let bytes:Arc<[u8]>=Arc::from(p.verified.into_checked().into_candidate().into_bytes());
        let old=std::mem::replace(&mut self.current,bytes);
        self.undo.push(old);self.redo.clear();self.revision=next;
        Ok(self.state())
    }
    pub fn undo(&mut self,revision:u64)->Result<State,Error>{
        self.require(revision)?;self.idle()?;
        let next=self.next_revision()?;
        let before=self.undo.pop().ok_or(Error::EmptyUndo)?;
        let current=std::mem::replace(&mut self.current,before);
        self.redo.push(current);self.revision=next;Ok(self.state())
    }
    pub fn redo(&mut self,revision:u64)->Result<State,Error>{
        self.require(revision)?;self.idle()?;
        let next=self.next_revision()?;
        let after=self.redo.pop().ok_or(Error::EmptyRedo)?;
        let current=std::mem::replace(&mut self.current,after);
        self.undo.push(current);self.revision=next;Ok(self.state())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::pe_resources as res;
    fn w(b:&mut[u8],i:usize,n:u16){b[i..i+2].copy_from_slice(&n.to_le_bytes())}
    fn d(b:&mut[u8],i:usize,n:u32){b[i..i+4].copy_from_slice(&n.to_le_bytes())}
    fn fixture()->Vec<u8>{
        let mut b=vec![0;0x800];b[..2].copy_from_slice(b"MZ");d(&mut b,60,0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");w(&mut b,0x84,0x14c);w(&mut b,0x86,2);w(&mut b,0x94,224);
        let o=0x98;w(&mut b,o,0x10b);d(&mut b,o+8,0x600);d(&mut b,o+28,0x400000);d(&mut b,o+32,0x1000);d(&mut b,o+36,0x200);
        d(&mut b,o+56,0x4000);d(&mut b,o+60,0x200);d(&mut b,o+92,16);d(&mut b,o+112,0x1000);d(&mut b,o+116,0x100);
        let s=o+224;b[s..s+5].copy_from_slice(b".rsrc");d(&mut b,s+8,0x400);d(&mut b,s+12,0x1000);d(&mut b,s+16,0x400);d(&mut b,s+20,0x200);d(&mut b,s+36,0x40000040);
        let s=s+40;b[s..s+5].copy_from_slice(b".data");d(&mut b,s+8,0x200);d(&mut b,s+12,0x3000);d(&mut b,s+16,0x200);d(&mut b,s+20,0x600);d(&mut b,s+36,0xc0000040);b[0x600..].fill(0x5a);
        w(&mut b,0x20e,3);
        for (i,(ty,id,rva,size)) in [(3u32,7u32,0x1200u32,33u32),(6,2,0x1250,40),(14,1,0x1300,20)].into_iter().enumerate(){
            let node=40+i*48;let lang=node+24;let record=184+i*16;
            d(&mut b,0x210+i*8,ty);d(&mut b,0x214+i*8,0x80000000|node as u32);
            w(&mut b,0x200+node+14,1);d(&mut b,0x200+node+16,id);d(&mut b,0x200+node+20,0x80000000|lang as u32);
            w(&mut b,0x200+lang+14,1);d(&mut b,0x200+lang+16,1046);d(&mut b,0x200+lang+20,record as u32);
            d(&mut b,0x200+record,rva);d(&mut b,0x200+record+4,size);
        }
        // Header-only PNG; graph resolution proves identity, not pixels.
        b[0x400..0x408].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        b[0x408..0x40c].copy_from_slice(&13u32.to_be_bytes());b[0x40c..0x410].copy_from_slice(b"IHDR");
        b[0x410..0x414].copy_from_slice(&32u32.to_be_bytes());b[0x414..0x418].copy_from_slice(&32u32.to_be_bytes());b[0x418]=8;b[0x419]=6;
        w(&mut b,0x450,4);for (i,n) in "Sair".encode_utf16().enumerate(){w(&mut b,0x452+2*i,n)}
        w(&mut b,0x502,1);w(&mut b,0x504,1);b[0x506]=32;b[0x507]=32;
        d(&mut b,0x50e,33);w(&mut b,0x512,7);b
    }
    fn request()->rebuild::Request{rebuild::Request{block:2,language:res::Identifier::Id(1046),slot:0,expected:"Sair".encode_utf16().collect(),replacement:"Encerrar programa".encode_utf16().collect()}}


    fn limits()->Limits{Limits{history:4,retained_bytes:65536,output_bytes:8192}}
    fn edit(s:&mut Session,q:&rebuild::Request){
        let rev=s.state().revision;let p=s.prepare(rev,q).unwrap();s.commit(rev,p.ticket).unwrap();
    }
    #[test]fn preview_is_nonmutating_and_commit_exact(){
        let b=fixture();let mut s=Session::open(&b,limits()).unwrap();let p=s.prepare(0,&request()).unwrap();
        assert_eq!(s.bytes(),b.as_slice());assert_eq!(s.original(),b.as_slice());assert_eq!(s.state().revision,0);
        let expected=s.preview_bytes(0,p.ticket).unwrap().to_vec();assert_ne!(expected,b);
        assert_eq!(s.commit(0,p.ticket).unwrap().revision,1);assert_eq!(s.bytes(),expected.as_slice());assert_eq!(s.original(),b.as_slice());
    }
    #[test]fn undo_redo_restores_exact_snapshots(){
        let b=fixture();let mut s=Session::open(&b,limits()).unwrap();edit(&mut s,&request());let after=s.bytes().to_vec();
        assert_eq!(s.undo(1).unwrap().revision,2);assert_eq!(s.bytes(),b.as_slice());
        assert_eq!(s.redo(2).unwrap().revision,3);assert_eq!(s.bytes(),after.as_slice());
    }
    #[test]fn rejects_stale_revision_and_wrong_ticket(){
        let b=fixture();let mut s=Session::open(&b,limits()).unwrap();let p=s.prepare(0,&request()).unwrap();
        let before=s.state();assert_eq!(s.commit(1,p.ticket),Err(Error::Revision));assert_eq!(s.commit(0,p.ticket+1),Err(Error::Ticket));
        assert_eq!(s.state(),before);s.commit(0,p.ticket).unwrap();assert_eq!(s.commit(0,p.ticket),Err(Error::Revision));
    }
    #[test]fn discard_retires_ticket_and_pending_blocks_other_actions(){
        let mut s=Session::open(&fixture(),limits()).unwrap();let p=s.prepare(0,&request()).unwrap();
        assert_eq!(s.prepare(0,&request()),Err(Error::Pending));assert_eq!(s.undo(0),Err(Error::Pending));
        s.discard(0,p.ticket).unwrap();let n=s.prepare(0,&request()).unwrap();
        assert_ne!(p.ticket,n.ticket);assert_eq!(s.commit(0,p.ticket),Err(Error::Ticket));
    }
    #[test]fn no_op_preserves_redo_and_revision(){
        let mut s=Session::open(&fixture(),limits()).unwrap();edit(&mut s,&request());s.undo(1).unwrap();
        let mut q=request();q.replacement=q.expected.clone();let p=s.prepare(2,&q).unwrap();assert!(p.no_op);
        let state=s.commit(2,p.ticket).unwrap();assert_eq!(state.revision,2);assert_eq!(state.redo,1);
        s.redo(2).unwrap();
    }
    #[test]fn new_commit_clears_redo_only_after_confirmation(){
        let mut s=Session::open(&fixture(),limits()).unwrap();edit(&mut s,&request());s.undo(1).unwrap();
        let mut q=request();q.replacement="Fechar".encode_utf16().collect();let p=s.prepare(2,&q).unwrap();
        assert_eq!(s.state().redo,1);s.discard(2,p.ticket).unwrap();assert_eq!(s.state().redo,1);
        edit(&mut s,&q);assert_eq!(s.state().redo,0);assert_eq!(s.redo(3),Err(Error::EmptyRedo));
    }
    #[test]fn failed_verification_leaves_state_and_bytes(){
        let b=fixture();let mut s=Session::open(&b,limits()).unwrap();let before=s.state();let mut q=request();q.expected[0]=65;
        assert!(matches!(s.prepare(0,&q),Err(Error::Verification(_))));assert_eq!(s.state(),before);assert_eq!(s.bytes(),b.as_slice());
    }
    #[test]fn history_and_retained_budget_fail_closed(){
        let b=fixture();let mut l=limits();l.history=1;let mut s=Session::open(&b,l).unwrap();edit(&mut s,&request());
        let mut q=request();q.expected=q.replacement.clone();q.replacement="Fechar".encode_utf16().collect();
        let before=s.state();assert_eq!(s.prepare(1,&q),Err(Error::Budget));assert_eq!(s.state(),before);
        let mut l=limits();l.retained_bytes=b.len()*2;let mut s=Session::open(&b,l).unwrap();
        assert!(s.prepare(0,&request()).is_err());assert!(!s.state().pending);assert_eq!(s.bytes(),b.as_slice());
    }
    #[test]fn invalid_limits_and_empty_history(){
        let b=fixture();let mut l=limits();l.history=0;assert!(matches!(Session::open(&b,l),Err(Error::Limits)));
        let mut s=Session::open(&b,limits()).unwrap();assert_eq!(s.undo(0),Err(Error::EmptyUndo));assert_eq!(s.redo(0),Err(Error::EmptyRedo));
        assert_eq!(s.commit(0,1),Err(Error::NoPending));
    }
}
