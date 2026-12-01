//! Deterministic read-only pseudo-IR renderer. Not executable C or recovered
//! source. Every emitted line carries a row, block or SSA definition scope.
use crate::{decompiler as d,decompiler_types as types,decompiler_variables as vars,decompiler_control as cf,
    control_flow_graph::{Destination,Kind},control_transfer::Predicate,instruction_route::Architecture,
    ir::{self,Type,ValueId},ir_ssa::{Id,Incoming}};
use d::ExpressionKind as E;
use crate::refactor_symbols::LocalSymbol;
use std::collections::BTreeMap;
pub const MAX_TEXT_BYTES:usize=8*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Types(types::Error),Budget,Invariant}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Scope{Window,Block(usize),Row{row:usize,address:u64},Definition(Id)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Line{pub text:String,pub scope:Scope}
#[derive(Debug)]
pub struct Output{pub program:types::Program,pub lines:Vec<Line>,pub text_bytes:usize}
struct Sink{lines:Vec<Line>,used:usize,limit:usize}
impl Sink{
    fn push(&mut self,scope:Scope,text:String)->Result<(),Error>{
        let next=self.used.checked_add(text.len()).and_then(|v|v.checked_add(1)).ok_or(Error::Budget)?;
        if next>self.limit{return Err(Error::Budget)}
        self.lines.push(Line{text,scope});self.used=next;Ok(())
    }
}
fn ty(t:Type)->String{match t{Type::Bool=>"bool".into(),Type::Bits(w)=>format!("bits{}",w.bits())}}
type Labels=BTreeMap<LocalSymbol,String>;
fn name<'a>(p:&'a types::Program,labels:&'a Labels,id:Id)->Result<&'a str,Error>{
    let v=p.variables.variables.get(id.index()).filter(|v|v.id==id).ok_or(Error::Invariant)?;
    Ok(labels.get(&LocalSymbol::Variable(id)).map(String::as_str).unwrap_or(&v.name))
}
fn block_name(labels:&Labels,id:usize)->String{
    labels.get(&LocalSymbol::Block(id)).cloned().unwrap_or_else(||format!("B{id}"))
}
fn temp(row:usize,id:ValueId)->String{format!("e{row}_{}",id.index())}
fn literal(bytes:&[u8])->String{
    use std::fmt::Write;
    let mut s=String::from("0x");
    for b in bytes.iter().rev(){write!(&mut s,"{b:02x}").expect("String formatting");}
    s
}
fn expr(p:&types::Program,labels:&Labels,row:usize,e:&d::Expression)->Result<String,Error>{
    let t=|id|temp(row,id);
    Ok(match &e.kind{
        E::Read(b)=>format!("slice({}, 0x{:x})",name(p,labels,b.version)?,b.slice.mask),
        E::Literal(b)=>literal(b),
        E::Boolean(b)=>b.to_string(),
        E::Unknown=>format!("unknown<{}>()",ty(e.ty)),
        E::Binary{op,left,right}=>{
            let f=match op{ir::Binary::Add=>"add_mod",ir::Binary::Sub=>"sub_mod",ir::Binary::Mul=>"mul_mod",
                ir::Binary::And=>"and",ir::Binary::Or=>"or",ir::Binary::Xor=>"xor",ir::Binary::Eq=>"eq",ir::Binary::Ult=>"ult"};
            format!("{f}({}, {})",t(*left),t(*right))
        },
        E::Unary{op,value}=>format!("{}({})",if *op==ir::Unary::Neg{"neg_mod"}else{"not"},t(*value)),
        E::Shift{op,value,amount}=>{
            let f=match op{ir::Shift::Left=>"shl",ir::Shift::LogicalRight=>"lshr",ir::Shift::ArithmeticRight=>"ashr",ir::Shift::RotateLeft=>"rol",ir::Shift::RotateRight=>"ror"};
            format!("{f}({}, {amount})",t(*value))
        },
        E::Extract{value,low}=>format!("extract({}, {low}, {})",t(*value),ty(e.ty)),
        E::Extend{kind,value}=>format!("{}({}, {})",if *kind==ir::Extend::Zero{"zext"}else{"sext"},t(*value),ty(e.ty)),
        E::Select{condition,yes,no}=>format!("select({}, {}, {})",t(*condition),t(*yes),t(*no)),
        E::Concat{high,low}=>format!("concat({}, {})",t(*high),t(*low)),
    })
}
fn destination(labels:&Labels,d:Destination)->String{match d{
    Destination::Block(i)=>block_name(labels,i),Destination::InteriorInstruction(a)=>format!("interior(0x{a:x})"),
    Destination::Undecoded(a)=>format!("undecoded(0x{a:x})"),Destination::OutsideWindow(a)=>format!("external(0x{a:x})"),
    Destination::Indirect=>"indirect_unknown".into(),Destination::Overflow=>"address_overflow".into(),
    Destination::Return=>"return_unknown_value".into(),Destination::Trap=>"trap".into(),Destination::Unknown=>"unknown_target".into(),
    Destination::EndOfWindow=>"end_of_window".into(),
}}
fn predicate(p:Predicate)->String{match p{
    Predicate::Unconditional=>"always".into(),Predicate::Condition(n)=>format!("condition_code({n})"),
    Predicate::RegisterTest=>"register_test_unknown".into(),Predicate::ThumbContextUnverified=>"thumb_context_unverified".into(),
}}
fn render(p:&types::Program,labels:&Labels,limit:usize)->Result<Sink,Error>{
    let mut out=Sink{lines:Vec::new(),used:0,limit};
    let c=&p.variables.control;
    let original=&c.expressions.original;
    out.push(Scope::Window,format!("// candidate window {:?} 0x{:x}: decoded {}/{} bytes; {:?}; open_entries={}",original.architecture,original.start,original.consumed,original.requested,original.stop,original.open_entries))?;
    out.push(Scope::Window,"// pseudo-IR only; unknown control, memory, flags and source types are not reconstructed".into())?;
    // Definitions are declared once; Phi inputs are edge-scoped, not eager assignments.
    for v in &p.variables.variables{
        let origin=match &v.origin{
            vars::Origin::Entry{block,incoming}=>{
                let mut s=format!("entry {}",block_name(labels,*block));
                for i in incoming{
                    use std::fmt::Write;
                    match i{
                        Incoming::External=>s.push_str(" external_unknown"),
                        Incoming::Predecessor{block,value}=>write!(&mut s," {}:{}",block_name(labels,*block),name(p,labels,*value)?).map_err(|_|Error::Invariant)?,
                    }
                    if s.len()>limit{return Err(Error::Budget)}
                }
                s
            },
            vars::Origin::Assignment{row,..}=>format!("write row {row}"),
            vars::Origin::Opaque{row}=>format!("opaque row {row}"),
        };
        out.push(Scope::Definition(v.id),format!("declare bits{} {}; // {origin}",v.storage_bits,name(p,labels,v.id)?))?;
    }
    for r in &c.regions{
        let (head,description)=match *r{
            cf::Region::Diamond{head,taken,fallthrough,join,predicate:p}=>(head,format!("diamond candidate: if {} -> {}, else {}, join {}",predicate(p),block_name(labels,taken),block_name(labels,fallthrough),block_name(labels,join))),
            cf::Region::SelfLoop{head,exit,predicate:p,repeat_on_taken}=>(head,format!("self-loop candidate: repeat {} on {}={}, exit {}",block_name(labels,head),predicate(p),repeat_on_taken,block_name(labels,exit))),
        };
        out.push(Scope::Block(head),format!("// {description}"))?;
    }
    for b in &c.blocks{
        out.push(Scope::Block(b.id),format!("{}: // 0x{:x}",block_name(labels,b.id),b.address))?;
        let end=b.first_row.checked_add(b.row_count).ok_or(Error::Invariant)?;
        for row in b.first_row..end{
            let o=original.statements.get(row).ok_or(Error::Invariant)?;
            let r=c.expressions.statements.get(row).ok_or(Error::Invariant)?;
            let scope=Scope::Row{row,address:o.address};
            out.push(scope,format!("  // 0x{:x} +{} bytes",o.address,o.length))?;
            for (i,e) in r.expressions.iter().enumerate(){
                out.push(scope,format!("  {} e{row}_{i} = {};",ty(e.ty),expr(p,labels,row,e)?))?;
            }
            match &o.kind{
                d::StatementKind::Assign{target,definition,previous,..}=>{
                    let root=r.root.ok_or(Error::Invariant)?;
                    let old=match previous{Some(id)=>name(p,labels,*id)?,None=>"none"};
                    // Explicit write masks retain high-byte placement and zero-extension.
                    out.push(scope,format!("  {} = write_slice({old}, {}, mask=0x{:x}, zero=0x{:x});",name(p,labels,*definition)?,temp(row,root),target.mask,target.zeroed))?;
                },
                d::StatementKind::NoGprEffect=>out.push(scope,"  no_gpr_effect;".into())?,
                d::StatementKind::Opaque{barrier}=>out.push(scope,format!("  opaque_instruction(barrier={barrier});"))?,
            }
        }
        for e in &b.outgoing{
            let kind=match e.kind{
                Kind::Sequential=>"next",Kind::Jump=>"jump",Kind::Call=>"call",
                Kind::PossibleReturn=>"possible_return",Kind::PredicateFalse=>"predicate_false",
                Kind::Return=>"return",Kind::Trap=>"trap",Kind::Unknown=>"unknown_transfer",
            };
            out.push(Scope::Block(b.id),format!("  edge {kind} [{}] -> {};",predicate(e.predicate),destination(labels,e.destination)))?;
        }
    }
    Ok(out)
}
pub fn generate(arch:Architecture,pc:u64,bytes:&[u8],limit:usize)->Result<Output,Error>{
    if limit==0||limit>MAX_TEXT_BYTES{return Err(Error::Budget)}
    let program=types::infer(arch,pc,bytes).map_err(Error::Types)?;
    let sink=render(&program,&Labels::new(),limit)?;
    Ok(Output{program,lines:sink.lines,text_bytes:sink.used})
}
/// Render validated semantic aliases without changing the analysis or its bytes.
pub(crate) fn generate_labeled(arch:Architecture,pc:u64,bytes:&[u8],labels:&Labels,limit:usize)->Result<Output,Error>{
    if limit==0||limit>MAX_TEXT_BYTES{return Err(Error::Budget)}
    let program=types::infer(arch,pc,bytes).map_err(Error::Types)?;
    for local in labels.keys(){
        match local{
            LocalSymbol::Variable(id) if program.variables.variables.get(id.index()).is_some_and(|v|v.id==*id)=>{},
            LocalSymbol::Block(i) if program.variables.control.blocks.get(*i).is_some_and(|b|b.id==*i)=>{},
            _=>return Err(Error::Invariant),
        }
    }
    let sink=render(&program,labels,limit)?;
    Ok(Output{program,lines:sink.lines,text_bytes:sink.used})
}
impl Output{
    pub fn text(&self)->String{
        let mut text=String::with_capacity(self.text_bytes);
        for line in &self.lines{text.push_str(&line.text);text.push('\n');}
        text
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn run(a:Architecture,b:&[u8])->Output{generate(a,0x1000,b,MAX_TEXT_BYTES).unwrap()}
    #[test]fn arm_constant_and_provenance(){
        let o=run(Architecture::A32,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]);
        assert!(o.lines.iter().any(|l|l.scope==Scope::Row{row:1,address:0x1004}&&l.text.contains("0x0000001e")));
        assert_eq!(o.text().len(),o.text_bytes);
    }
    #[test]fn masks_and_partial_preservation(){
        let o=run(Architecture::X64,&[0xb8,42,0,0,0,0xb4,7]);let s=o.text();
        assert!(s.contains("mask=0xffffffff, zero=0xffffffff00000000"));
        assert!(s.contains("mask=0xff00, zero=0x0"));
        assert!(s.contains("write_slice(gpr0_v"));
    }
    #[test]fn diamond_and_phi_are_explicit(){
        let o=run(Architecture::X64,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1]);let s=o.text();
        assert!(s.contains("diamond candidate"));assert!(s.contains("predicate_false"));
        assert!(s.contains("entry B3 B1:"));assert!(s.contains("B2:"));
    }
    #[test]fn opaque_and_external_targets_remain_explicit(){
        let o=run(Architecture::X64,&[0x01,0xd8,0xeb,0x7f]);let s=o.text();
        assert!(s.contains("opaque_instruction(barrier=true)"));assert!(s.contains("external("));
    }
    #[test]fn unknown_thumb_context_is_not_guessed(){
        let o=run(Architecture::Thumb,&[0x40,0xf2,1,0]);assert!(o.text().contains("opaque_instruction"));
    }
    #[test]fn exact_text_budget_and_determinism(){
        let bytes=[0xb8,42,0,0,0,0x48,0x89,0xc1];
        let a=run(Architecture::X64,&bytes);
        let b=generate(Architecture::X64,0x1000,&bytes,a.text_bytes).unwrap();
        assert_eq!(a.lines,b.lines);
        assert!(matches!(generate(Architecture::X64,0x1000,&bytes,a.text_bytes-1),Err(Error::Budget)));
        assert!(matches!(generate(Architecture::X64,0x1000,&bytes,MAX_TEXT_BYTES+1),Err(Error::Budget)));
    }
}
