use negrodroid_core::{instruction_operands as o,instruction_route::Architecture as A,aarch64_decode as z,x86_decode as x};
use o::{Operand as O,Register as R,Projection as P};
fn row(a:A,b:&[u8])->P{o::decode(a,0,b).unwrap().rows.remove(0).operands}
fn xr(index:u8,bits:u8,high_byte:bool)->O{O::Register(R::X86{index,bits,high_byte})}
fn ar(index:u8)->O{O::Register(R::Arm32(index))}
fn imm(value:u64,raw:u64,encoded_bits:u8,shift:u8)->O{O::Immediate{value,raw,encoded_bits,shift}}
#[test]fn x86_immediate_widths(){
    assert_eq!(row(A::X86,&[0xb8,0x34,0x12,0,0]),P::Explicit(vec![xr(0,32,false),imm(0x1234,0x1234,32,0)]));
    assert_eq!(row(A::X64,&[0x49,0xb8,1,2,3,4,5,6,7,8]),P::Explicit(vec![xr(8,64,false),imm(0x0807060504030201,0x0807060504030201,64,0)]));
}
#[test]fn high_bytes_distinct_from_rex_low_bytes(){
    assert_eq!(row(A::X64,&[0x88,0xe0]),P::Explicit(vec![xr(0,8,false),xr(0,8,true)]));
    assert_eq!(row(A::X64,&[0x40,0x88,0xe0]),P::Explicit(vec![xr(0,8,false),xr(4,8,false)]));
}
#[test]fn x86_immediate_raw_and_extended(){
    assert_eq!(row(A::X64,&[0x48,0x83,0xc0,0xff]),P::Explicit(vec![xr(0,64,false),imm(u64::MAX,255,8,0)]));
}
#[test]fn x86_memory_keeps_address_metadata(){
    let P::Explicit(v)=row(A::X64,&[0x64,0x48,0x8b,0x43,0xf8]) else{panic!("missing operands")};
    assert_eq!(v[0],xr(0,64,false));
    let O::X86Memory{address,address_bits,operand_bits,segment}=v[1] else{panic!("missing memory")};
    assert_eq!(address.base,x::Base::Register(3));assert_eq!(address.displacement,-8);
    assert_eq!((address_bits,operand_bits,segment),(64,64,Some(x::Segment::Fs)));
}
#[test]fn a32_rotated_immediate(){
    assert_eq!(row(A::A32,&0xe3a004ffu32.to_le_bytes()),P::Explicit(vec![ar(0),imm(0xff000000,0x4ff,12,0)]));
}
#[test]fn thumb_immediate_and_offsets(){
    let p=o::decode(A::Thumb,0x1000,&[0x2a,0x21,0,0xbf]).unwrap();
    assert_eq!(p.rows[0].operands,P::Explicit(vec![ar(1),imm(42,42,8,0)]));
    assert_eq!((p.rows[1].address,p.rows[1].offset,p.rows[1].length),(0x1002,2,2));
    assert_eq!(p.rows[1].operands,P::Explicit(vec![]));
}
#[test]fn a64_sp_and_zero_distinct(){
    let sp=O::Register(R::Arm64(z::Register::StackPointer{wide:true}));
    let zr=O::Register(R::Arm64(z::Register::Zero{wide:true}));
    assert_eq!(row(A::A64,&0x910007ffu32.to_le_bytes()),P::Explicit(vec![sp,sp,imm(1,1,12,0)]));
    assert_eq!(row(A::A64,&0xf10007ffu32.to_le_bytes()),P::Explicit(vec![zr,sp,imm(1,1,12,0)]));
    let P::Explicit(v)=row(A::A64,&0x914007ffu32.to_le_bytes()) else{panic!("missing operands")};
    assert_eq!(v[2],imm(4096,1,12,12));
}
#[test]fn unknown_unprojected_and_empty_are_distinct(){
    assert_eq!(row(A::A64,&[255;4]),P::Unknown);
    assert_eq!(row(A::A32,&[255;4]),P::Unknown);
    assert_eq!(row(A::X64,&[0x90]),P::Explicit(vec![]));
    assert_eq!(row(A::X64,&[0xeb,0]),P::Explicit(vec![O::Target(o::Target::Address(2))]));
    assert_eq!(row(A::X64,&[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f]),P::NotProjected);
}
#[test]fn partial_and_rejected_windows(){
    let p=o::decode(A::X64,0,&[0x90,0x0f]).unwrap();
    assert_eq!((p.consumed,p.stop,p.rows.len()),(1,o::Stop::Truncated,1));
    let p=o::decode(A::X64,0,&[0x90,0x66,0x66]).unwrap();
    assert_eq!((p.consumed,p.stop),(1,o::Stop::Unsupported));
    assert!(o::decode(A::Thumb,0,&[0,0xf0]).is_err());
    assert!(o::decode(A::X64,0,&[0;4097]).is_err());
}
#[test]fn max_page_and_unsigned_pc(){
    let p=o::decode(A::X64,0,&[0x90;4096]).unwrap();
    assert_eq!(p.rows.len(),4096);assert_eq!(p.consumed,4096);
    assert_eq!(o::decode(A::X64,u64::MAX-1,&[0x90]).unwrap().rows[0].address,u64::MAX-1);
}
