use negrodroid_core::{register_alias as m,register_access as a,control_transfer as f,instruction_route::Architecture as A};
use m::Storage as S;
fn x(index:u8,bits:u8,high_byte:bool)->a::Register{a::Register::X86{index,bits,high_byte}}
fn z(index:u8,bits:u8,stack:bool)->a::Register{a::Register::Arm64{index,bits,stack}}
#[test]fn x86_aliases_and_high_byte(){
    let al=m::normalize(A::X64,x(0,8,false),false).unwrap();
    let ah=m::normalize(A::X64,x(0,8,true),false).unwrap();
    let ax=m::normalize(A::X64,x(0,16,false),false).unwrap();
    assert_eq!(al.mask,0xff);assert_eq!(ah.mask,0xff00);assert_eq!(ax.mask,0xffff);
    assert!(!al.overlaps(ah));assert!(ax.overlaps(ah));assert!(ax.overlaps(al));
    assert!(!al.overlaps(m::normalize(A::X64,x(1,64,false),false).unwrap()));
}
#[test]fn zero_extension_is_write_only_and_mode_specific(){
    for arch in [A::X86,A::X64]{
        let read=m::normalize(arch,x(0,32,false),false).unwrap();
        let write=m::normalize(arch,x(0,32,false),true).unwrap();
        assert_eq!(read.mask,0xffffffff);assert_eq!(read.zeroed,0);
        assert_eq!(write.zeroed,if arch==A::X64{0xffffffff00000000}else{0});
    }
    assert_eq!(m::normalize(A::X64,x(0,16,false),true).unwrap().affected(),0xffff);
    assert_eq!(m::normalize(A::X64,x(0,64,false),true).unwrap().affected(),u64::MAX);
}
#[test]fn arm64_stack_is_distinct_from_general_storage(){
    let sp=m::normalize(A::A64,z(31,32,true),true).unwrap();
    assert_eq!(sp.storage,S::Arm64Sp);assert_eq!(sp.affected(),u64::MAX);
    let r=m::normalize(A::A64,z(30,64,false),false).unwrap();
    assert!(!sp.overlaps(r));
    assert_eq!(m::normalize(A::A64,z(31,64,false),true),Err(m::Error::InvalidRegister));
}
#[test]fn rejects_malformed_or_foreign_registers(){
    for r in [x(16,64,false),x(4,8,true),x(0,16,true),x(0,0,false),x(0,65,false),a::Register::Arm32(0)]{
        assert_eq!(m::normalize(A::X64,r,false),Err(m::Error::InvalidRegister));
    }
    for r in [x(8,32,false),x(4,8,false),x(0,64,false)]{assert!(m::normalize(A::X86,r,false).is_err());}
    assert!(m::normalize(A::A32,a::Register::Arm32(15),false).is_err());
    assert!(m::normalize(A::A64,z(1,64,true),false).is_err());
}
#[test]fn merge_overlapping_reads_and_write_masks(){
    let a=m::analyze(A::X64,0,&[0x88,0xc4,0x89,0xd8,0x48,0x01,0xd8]).unwrap();
    let r=&a.rows[0].accesses[0];
    assert_eq!((r.storage,r.read,r.write,r.zeroed,r.definite_write),(S::X86(0),0xff,0xff00,0,0xff00));
    let r=&a.rows[1].accesses[0];assert_eq!((r.write,r.zeroed,r.definite_write),(0xffffffff,0xffffffff00000000,u64::MAX));
    assert_eq!(a.rows[2].accesses[0].read,u64::MAX);assert_eq!(a.rows[2].accesses[0].write,u64::MAX);
}
#[test]fn predicated_writes_are_not_definite_kills(){
    let a=m::analyze(A::A32,0,&0x12810001u32.to_le_bytes()).unwrap();
    assert_eq!(a.rows[0].predicate,f::Predicate::Condition(1));
    assert_eq!(a.rows[0].accesses[0].write,0xffffffff);assert_eq!(a.rows[0].accesses[0].definite_write,0);
    let a=m::analyze(A::Thumb,0,&[1,0x20]).unwrap();
    assert_eq!(a.rows[0].accesses[0].definite_write,0);
    let a=m::analyze(A::A64,0,&0xffffffffu32.to_le_bytes()).unwrap();
    assert_eq!(a.rows[0].coverage,a::Coverage::Unknown);assert!(a.rows[0].accesses.is_empty());
}
