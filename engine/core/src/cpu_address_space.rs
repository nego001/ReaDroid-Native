//! 123B: owned, bounded virtual address space for controlled CPU fixtures.
//! All addresses are guest offsets. No host mapping, native execution,
//! external process access, paging hardware, or OS memory protection.
//! Each operation must fit one region; adjacent regions are not coalesced.
use crate::instruction_route::Architecture as A;
use std::collections::BTreeMap;
pub const MAX_REGIONS:usize=128;
pub const MAX_BYTES:usize=16*1024*1024;
pub const MAX_TRANSFER:usize=64*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Permissions{pub read:bool,pub write:bool,pub execute:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Access{Read,Write,Execute}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Limits,Empty,Address,Overflow,Overlap,Budget,RegionLimit,Unmapped,CrossRegion,Permission(Access),Policy,Transfer,Missing}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Limits{pub regions:usize,pub bytes:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Region{pub base:u64,pub length:usize,pub permissions:Permissions}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Usage{pub regions:usize,pub bytes:usize}
struct Mapping{bytes:Vec<u8>,permissions:Permissions}
pub struct AddressSpace{arch:A,limits:Limits,regions:BTreeMap<u64,Mapping>,used:usize}
impl AddressSpace{
    pub fn new(arch:A,limits:Limits)->Result<Self,Error>{
        if limits.regions==0||limits.regions>MAX_REGIONS||limits.bytes==0||limits.bytes>MAX_BYTES{return Err(Error::Limits)}
        Ok(Self{arch,limits,regions:BTreeMap::new(),used:0})
    }
    pub fn architecture(&self)->A{self.arch}
    pub fn usage(&self)->Usage{Usage{regions:self.regions.len(),bytes:self.used}}
    pub fn regions(&self)->Vec<Region>{
        self.regions.iter().map(|(&base,m)|Region{base,length:m.bytes.len(),permissions:m.permissions}).collect()
    }
    // Inclusive last byte allows the highest representable guest address.
    fn last(&self,base:u64,len:usize)->Result<u64,Error>{
        if len==0{return Err(Error::Empty)}
        let span=u64::try_from(len-1).map_err(|_|Error::Overflow)?;
        let last=base.checked_add(span).ok_or(Error::Overflow)?;
        if matches!(self.arch,A::X86|A::A32|A::Thumb)&&last>u32::MAX as u64{return Err(Error::Address)}
        Ok(last)
    }
    fn policy(p:Permissions)->Result<(),Error>{
        // Laboratory W^X: writable and executable may never coexist.
        if p.write&&p.execute{return Err(Error::Policy)}
        Ok(())
    }
    fn admit_map(&self,base:u64,len:usize,p:Permissions)->Result<usize,Error>{
        Self::policy(p)?;
        let end=self.last(base,len)?;
        let total=self.used.checked_add(len).ok_or(Error::Overflow)?;
        if total>self.limits.bytes{return Err(Error::Budget)}
        if self.regions.len()>=self.limits.regions{return Err(Error::RegionLimit)}
        if let Some((&b,m))=self.regions.range(..=base).next_back(){
            if self.last(b,m.bytes.len())?>=base{return Err(Error::Overlap)}
        }
        if let Some((&b,_))=self.regions.range(base..).next(){
            if b<=end{return Err(Error::Overlap)}
        }
        Ok(total)
    }
    pub fn map_zero(&mut self,base:u64,len:usize,p:Permissions)->Result<(),Error>{
        let total=self.admit_map(base,len,p)?;
        self.regions.insert(base,Mapping{bytes:vec![0;len],permissions:p});self.used=total;Ok(())
    }
    /// Initialization is an explicit mapping operation, not a guest write.
    pub fn map_bytes(&mut self,base:u64,bytes:&[u8],p:Permissions)->Result<(),Error>{
        let total=self.admit_map(base,bytes.len(),p)?;
        self.regions.insert(base,Mapping{bytes:bytes.to_vec(),permissions:p});self.used=total;Ok(())
    }
    pub fn protect(&mut self,base:u64,p:Permissions)->Result<(),Error>{
        Self::policy(p)?;
        let m=self.regions.get_mut(&base).ok_or(Error::Missing)?;
        m.permissions=p;Ok(())
    }
    pub fn unmap(&mut self,base:u64)->Result<(),Error>{
        let len=self.regions.get(&base).ok_or(Error::Missing)?.bytes.len();
        let remaining=self.used.checked_sub(len).ok_or(Error::Overflow)?;
        self.regions.remove(&base);self.used=remaining;Ok(())
    }
    fn locate(&self,address:u64,len:usize,access:Access)->Result<(u64,usize),Error>{
        if len>MAX_TRANSFER{return Err(Error::Transfer)}
        let last=self.last(address,len)?;
        let (&base,m)=self.regions.range(..=address).next_back().ok_or(Error::Unmapped)?;
        let end=self.last(base,m.bytes.len())?;
        if address>end{return Err(Error::Unmapped)}
        if last>end{return Err(Error::CrossRegion)}
        let allowed=match access{Access::Read=>m.permissions.read,Access::Write=>m.permissions.write,Access::Execute=>m.permissions.execute};
        if !allowed{return Err(Error::Permission(access))}
        let offset=usize::try_from(address-base).map_err(|_|Error::Overflow)?;
        Ok((base,offset))
    }
    pub fn read(&self,address:u64,len:usize)->Result<&[u8],Error>{
        let (b,o)=self.locate(address,len,Access::Read)?;
        Ok(&self.regions[&b].bytes[o..o+len])
    }
    /// Execute permission is independent of data-read permission.
    pub fn fetch(&self,address:u64,len:usize)->Result<&[u8],Error>{
        let (b,o)=self.locate(address,len,Access::Execute)?;
        Ok(&self.regions[&b].bytes[o..o+len])
    }
    pub fn write(&mut self,address:u64,bytes:&[u8])->Result<(),Error>{
        let (b,o)=self.locate(address,bytes.len(),Access::Write)?;
        let m=self.regions.get_mut(&b).ok_or(Error::Missing)?;
        m.bytes[o..o+bytes.len()].copy_from_slice(bytes);Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const RW:Permissions=Permissions{read:true,write:true,execute:false};
    const RX:Permissions=Permissions{read:true,write:false,execute:true};
    const X:Permissions=Permissions{read:false,write:false,execute:true};
    fn space(a:A)->AddressSpace{AddressSpace::new(a,Limits{regions:8,bytes:65536}).unwrap()}
    #[test]fn initialized_and_zero_regions_are_independent(){
        let mut m=space(A::X64);let mut source=vec![1,2,3,4];
        m.map_bytes(0x1000,&source,RX).unwrap();source[0]=9;
        m.map_zero(0x2000,4,RW).unwrap();m.write(0x2001,&[8,7]).unwrap();
        assert_eq!(m.fetch(0x1000,4),Ok(&[1,2,3,4][..]));
        assert_eq!(m.read(0x2000,4),Ok(&[0,8,7,0][..]));
    }
    #[test]fn permissions_checked_independently(){
        let mut m=space(A::A64);m.map_bytes(0x1000,&[1,2,3,4],X).unwrap();
        assert_eq!(m.read(0x1000,1),Err(Error::Permission(Access::Read)));
        assert_eq!(m.write(0x1000,&[9]),Err(Error::Permission(Access::Write)));
        assert_eq!(m.fetch(0x1000,4),Ok(&[1,2,3,4][..]));
        m.map_zero(0x2000,4,RW).unwrap();assert_eq!(m.fetch(0x2000,1),Err(Error::Permission(Access::Execute)));
    }
    #[test]fn wx_policy_and_protection_transitions(){
        let mut m=space(A::X64);let wx=Permissions{read:true,write:true,execute:true};
        assert_eq!(m.map_zero(0,4,wx),Err(Error::Policy));m.map_zero(0,4,RW).unwrap();
        m.write(0,&[1,2,3,4]).unwrap();assert_eq!(m.protect(0,wx),Err(Error::Policy));
        assert_eq!(m.regions()[0].permissions,RW);m.protect(0,RX).unwrap();
        assert_eq!(m.fetch(0,4),Ok(&[1,2,3,4][..]));assert_eq!(m.write(0,&[9]),Err(Error::Permission(Access::Write)));
        assert_eq!(m.protect(1,RW),Err(Error::Missing));
    }
    #[test]fn overlaps_rejected_and_adjacent_regions_remain_separate(){
        let mut m=space(A::X86);m.map_zero(100,4,RW).unwrap();
        for (b,n) in [(99,2),(100,4),(101,1),(98,10)]{assert_eq!(m.map_zero(b,n,RW),Err(Error::Overlap));}
        m.map_zero(104,4,RW).unwrap();
        assert_eq!(m.read(102,4),Err(Error::CrossRegion));assert_eq!(m.write(102,&[1,2,3,4]),Err(Error::CrossRegion));
        assert_eq!(m.read(100,4),Ok(&[0;4][..]));assert_eq!(m.read(104,4),Ok(&[0;4][..]));
    }
    #[test]fn guest_width_and_inclusive_maximum_address(){
        for a in [A::X86,A::A32,A::Thumb]{
            let mut m=space(a);let top=u32::MAX as u64;
            assert_eq!(m.map_zero(top,2,RW),Err(Error::Address));m.map_zero(top,1,RW).unwrap();
            m.write(top,&[9]).unwrap();assert_eq!(m.read(top,1),Ok(&[9][..]));
        }
        let mut m=space(A::X64);assert_eq!(m.map_zero(u64::MAX,2,RW),Err(Error::Overflow));
        m.map_zero(u64::MAX,1,RW).unwrap();assert_eq!(m.read(u64::MAX,1),Ok(&[0][..]));
    }
    #[test]fn budget_and_region_limits_reclaimed(){
        let mut m=AddressSpace::new(A::A64,Limits{regions:2,bytes:8}).unwrap();
        m.map_zero(0,4,RW).unwrap();assert_eq!(m.map_zero(10,5,RW),Err(Error::Budget));
        m.map_zero(10,2,RW).unwrap();assert_eq!(m.map_zero(20,1,RW),Err(Error::RegionLimit));
        assert_eq!(m.usage(),Usage{regions:2,bytes:6});m.unmap(0).unwrap();
        m.map_zero(20,6,RW).unwrap();assert_eq!(m.usage(),Usage{regions:2,bytes:8});
        assert_eq!(m.unmap(0),Err(Error::Missing));assert_eq!(m.read(0,1),Err(Error::Unmapped));
    }
    #[test]fn transfers_and_unmapped_fail_without_mutation(){
        let mut m=space(A::X64);m.map_zero(0x1000,65536,RW).unwrap();
        assert_eq!(m.read(0,1),Err(Error::Unmapped));assert_eq!(m.read(0x1000,0),Err(Error::Empty));
        assert_eq!(m.read(0x1000,MAX_TRANSFER+1),Err(Error::Transfer));
        assert_eq!(m.write(0x10fff,&[1,2]),Err(Error::CrossRegion));
        assert_eq!(m.read(0x10fff,1),Ok(&[0][..]));
    }
    #[test]fn no_cross_instance_alias_and_ordered_inventory(){
        let mut a=space(A::A32);let mut b=space(A::A32);
        a.map_zero(100,4,RW).unwrap();a.map_zero(0,4,RW).unwrap();b.map_zero(100,4,RW).unwrap();
        a.write(100,&[1]).unwrap();assert_eq!(b.read(100,1),Ok(&[0][..]));
        assert_eq!(a.regions().iter().map(|r|r.base).collect::<Vec<_>>(),vec![0,100]);
    }
    #[test]fn invalid_limits_and_empty_mappings(){
        assert!(matches!(AddressSpace::new(A::X64,Limits{regions:0,bytes:1}),Err(Error::Limits)));
        let mut m=space(A::X64);assert_eq!(m.map_zero(0,0,RW),Err(Error::Empty));
        assert_eq!(m.map_bytes(0,&[],RX),Err(Error::Empty));assert_eq!(m.usage(),Usage{regions:0,bytes:0});
    }
}
