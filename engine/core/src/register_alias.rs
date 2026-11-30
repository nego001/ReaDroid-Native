//! Normalize GPR spellings to architecture-local storage and bit masks.
//! A possible write is not a proven kill. Conditional execution and Thumb
//! context are carried through, and unsupported effects remain barriers.
//! Masks describe register-result dependencies, not exact changed bits:
//! e.g. MOVK reads the old destination and produces a full new value.
use crate::{register_access as a,control_transfer as f,instruction_route::Architecture as A};
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Storage{X86(u8),Arm32(u8),Arm64(u8),Arm64Sp}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Slice{pub storage:Storage,pub mask:u64,pub zeroed:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Access(a::Error),InvalidRegister,Invariant}
fn low(bits:u8)->u64{if bits==64{u64::MAX}else{(1u64<<bits)-1}}
pub fn normalize(arch:A,reg:a::Register,write:bool)->Result<Slice,Error>{
    use a::Register as R;
    let (storage,bits,shift,zero)=match (arch,reg){
        (A::X86|A::X64,R::X86{index,bits,high_byte})=>{
            let wide=arch==A::X64;
            if index>=if wide{16}else{8}||!matches!(bits,8|16|32|64)||(!wide&&bits==64)
                ||(high_byte&&(index>=4||bits!=8))||(!wide&&bits==8&&!high_byte&&index>=4){return Err(Error::InvalidRegister)}
            (Storage::X86(index),bits,if high_byte{8}else{0},if wide&&bits==32&&write{0xffffffff00000000}else{0})
        },
        (A::A32|A::Thumb,R::Arm32(index)) if index<15=>(Storage::Arm32(index),32,0,0),
        (A::A64,R::Arm64{index,bits,stack}) if matches!(bits,32|64)&&((index<31&&!stack)||(index==31&&stack))=>{
            (if stack{Storage::Arm64Sp}else{Storage::Arm64(index)},bits,0,if bits==32&&write{0xffffffff00000000}else{0})
        },
        _=>return Err(Error::InvalidRegister),
    };
    Ok(Slice{storage,mask:low(bits)<<shift,zeroed:zero})
}
impl Slice{
    pub fn affected(self)->u64{self.mask|self.zeroed}
    pub fn overlaps(self,other:Self)->bool{self.storage==other.storage&&self.affected()&other.affected()!=0}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Access{pub storage:Storage,pub read:u64,pub write:u64,pub zeroed:u64,pub definite_write:u64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Row{pub address:u64,pub offset:usize,pub length:usize,pub predicate:f::Predicate,pub coverage:a::Coverage,pub accesses:Vec<Access>}
#[derive(Debug,PartialEq,Eq)]
pub struct Analysis{pub architecture:A,pub consumed:usize,pub stop:f::Stop,pub rows:Vec<Row>}
pub fn analyze(arch:A,pc:u64,input:&[u8])->Result<Analysis,Error>{
    let source=a::analyze(arch,pc,input).map_err(Error::Access)?;
    let mut rows=Vec::with_capacity(source.rows.len());
    for r in source.rows{
        if r.coverage!=a::Coverage::KnownGpr&&(!r.reads.is_empty()||!r.writes.is_empty()){return Err(Error::Invariant)}
        let mut merged=std::collections::BTreeMap::<Storage,Access>::new();
        for (write,registers) in [(false,r.reads),(true,r.writes)]{
            for reg in registers{
                let slice=normalize(arch,reg,write)?;
                let v=merged.entry(slice.storage).or_insert(Access{storage:slice.storage,read:0,write:0,zeroed:0,definite_write:0});
                if write{v.write|=slice.mask;v.zeroed|=slice.zeroed;}else{v.read|=slice.mask;}
            }
        }
        let accesses=merged.into_values().map(|mut v|{
            // Overlapping explicit writes make a zero-result claim ambiguous.
            v.zeroed&=!v.write;
            if r.predicate==f::Predicate::Unconditional{v.definite_write=v.write|v.zeroed;}
            v
        }).collect();
        rows.push(Row{address:r.address,offset:r.offset,length:r.length,predicate:r.predicate,coverage:r.coverage,accesses});
    }
    Ok(Analysis{architecture:arch,consumed:source.consumed,stop:source.stop,rows})
}
