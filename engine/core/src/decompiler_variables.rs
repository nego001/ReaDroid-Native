//! Recover stable SSA-backed variable candidates, not original source names.
//! Each definition keeps a distinct identity. Phi and opaque inputs remain
//! explicit. No stack slots, memory aliasing or debug-symbol inference.
use crate::{decompiler_control as cf,instruction_route::Architecture,ir_ssa::{Id,Kind,Incoming},register_alias::{Storage,Slice}};
pub const MAX_REFERENCES:usize=1_048_576;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Control(cf::Error),Budget,Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Origin{
    Entry{block:usize,incoming:Vec<Incoming>},
    Assignment{row:usize,slice:Slice,previous:Option<Id>},
    Opaque{row:usize},
}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Use{
    Read{row:usize,slot:usize},
    Preserve{row:usize},
    Phi{definition:Id,predecessor:usize},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Variable{
    pub id:Id,pub name:String,pub storage:Storage,pub storage_bits:u16,
    pub origin:Origin,pub uses:Vec<Use>,
}
#[derive(Debug)]
pub struct Program{pub control:cf::Program,pub variables:Vec<Variable>}
fn name(s:Storage,index:usize)->String{
    let prefix=match s{Storage::X86(n)=>format!("gpr{n}"),Storage::Arm32(n)=>format!("r{n}"),Storage::Arm64(n)=>format!("x{n}"),Storage::Arm64Sp=>"sp".to_owned()};
    format!("{prefix}_v{index}")
}
fn add(vars:&mut [Variable],id:Id,storage:Storage,use_:Use,count:&mut usize)->Result<(),Error>{
    *count=count.checked_add(1).ok_or(Error::Budget)?;
    if *count>MAX_REFERENCES{return Err(Error::Budget)}
    let v=vars.get_mut(id.index()).ok_or(Error::Invariant)?;
    if v.storage!=storage{return Err(Error::Invariant)}
    v.uses.push(use_);Ok(())
}
pub fn recover(arch:Architecture,pc:u64,bytes:&[u8])->Result<Program,Error>{
    let control=cf::structure(arch,pc,bytes).map_err(Error::Control)?;
    let s=&control.expressions.original.evidence;
    let bits=match arch{Architecture::X86|Architecture::A32|Architecture::Thumb=>32,_=>64};
    // Enumerate authoritative definitions, including unreferenced opaque versions.
    let mut variables=Vec::with_capacity(s.definitions.len());
    for (index,d) in s.definitions.iter().enumerate(){
        let id=Id::from_index(index).ok_or(Error::Invariant)?;
        let origin=match &d.kind{
            Kind::Phi{block,inputs}=>Origin::Entry{block:*block,incoming:inputs.clone()},
            Kind::Write{row,slice,previous,..}=>Origin::Assignment{row:*row,slice:*slice,previous:*previous},
            Kind::Opaque{row}=>Origin::Opaque{row:*row},
        };
        variables.push(Variable{id,name:name(d.storage,index),storage:d.storage,storage_bits:bits,origin,uses:Vec::new()});
    }
    let mut count=0;
    for (row,r) in s.rows.iter().enumerate(){for (slot,b) in r.inputs.iter().enumerate(){
        add(&mut variables,b.version,b.slice.storage,Use::Read{row,slot},&mut count)?;
    }}
    for (index,d) in s.definitions.iter().enumerate(){
        let id=variables[index].id;
        match &d.kind{
            Kind::Phi{inputs,..}=>for incoming in inputs{
                if let Incoming::Predecessor{block,value}=*incoming{
                    add(&mut variables,value,d.storage,Use::Phi{definition:id,predecessor:block},&mut count)?;
                }
            },
            Kind::Write{row,previous:Some(p),..}=>add(&mut variables,*p,d.storage,Use::Preserve{row:*row},&mut count)?,
            _=>{},
        }
    }
    for v in &mut variables{v.uses.sort_unstable();v.uses.dedup();}
    Ok(Program{control,variables})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn distinct_versions_and_stable_names(){
        let bytes=[0xb8,1,0,0,0,0xb8,2,0,0,0,0x48,0x89,0xc1];
        let p=recover(Architecture::X64,0,&bytes).unwrap();
        let s=&p.control.expressions.original.evidence;
        let a=s.rows[0].output.unwrap();let b=s.rows[1].output.unwrap();
        assert_ne!(p.variables[a.index()].name,p.variables[b.index()].name);
        assert!(p.variables[b.index()].uses.contains(&Use::Read{row:2,slot:0}));
        assert_eq!(p.variables,recover(Architecture::X64,0,&bytes).unwrap().variables);
    }
    #[test]fn partial_write_keeps_preservation_dependency(){
        let p=recover(Architecture::X64,0,&[0xb8,1,0,0,0,0xb4,2]).unwrap();
        let a=p.control.expressions.original.evidence.rows[0].output.unwrap();
        assert!(p.variables[a.index()].uses.contains(&Use::Preserve{row:1}));
    }
    #[test]fn phi_keeps_incoming_versions_distinct(){
        let p=recover(Architecture::X64,0,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1]).unwrap();
        let s=&p.control.expressions.original.evidence;
        let id=s.rows.last().unwrap().inputs[0].version;
        let Origin::Entry{incoming,..}=&p.variables[id.index()].origin else{panic!("phi")};
        assert_eq!(incoming.len(),2);
        for i in incoming{let Incoming::Predecessor{block,value}=*i else{panic!("external")};
            assert!(p.variables[value.index()].uses.contains(&Use::Phi{definition:id,predecessor:block}));}
    }
    #[test]fn overwritten_opaque_definitions_are_retained(){
        let p=recover(Architecture::X64,0,&[0xb8,1,0,0,0,0x01,0xd8,0x01,0xd8,0xb8,2,0,0,0]).unwrap();
        assert_eq!(p.variables.len(),p.control.expressions.original.evidence.definitions.len());
        assert!(p.variables.iter().any(|v|matches!(&v.origin,Origin::Opaque{row:1})&&v.uses.is_empty()));
    }
    #[test]fn architecture_width_and_storage_are_explicit(){
        let p=recover(Architecture::A32,0,&[0x0a,0x00,0xa0,0xe3]).unwrap();
        assert!(p.variables.iter().all(|v|v.storage_bits==32&&v.storage==Storage::Arm32(0)));
    }
    #[test]fn no_registers_produces_no_variables(){
        let p=recover(Architecture::X64,0,&[0x90]).unwrap();assert!(p.variables.is_empty());
    }
}
