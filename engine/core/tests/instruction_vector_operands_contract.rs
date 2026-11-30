use negrodroid_core::{instruction_operands as o,instruction_route::Architecture as A,x86_decode as x};
use o::{Operand as O,Projection as P};
use x::WriteMask as M;
fn p(a:A,b:&[u8])->P{o::decode(a,0,b).unwrap().rows.remove(0).operands}
fn w(n:u32)->P{p(A::A64,&n.to_le_bytes())}
fn v(index:u8,bits:u16,mask:M)->O{O::X86Vector{index,bits,mask}}
fn f(index:u8,bits:u8)->O{O::Arm64Fp{index,bits}}
fn av(index:u8,bits:u8,element_bits:u8)->O{O::Arm64Vector{index,bits,element_bits}}
#[test]fn sse_registers_both_x86_modes(){
    for arch in [A::X86,A::X64]{
        assert_eq!(p(arch,&[0x0f,0x58,0xc1]),P::Explicit(vec![v(0,128,M::None),v(1,128,M::None)]));
        assert_eq!(p(arch,&[0x66,0x0f,0xef,0xc0]),P::Explicit(vec![v(0,128,M::None),v(0,128,M::None)]));
    }
}
#[test]fn scalar_memory_width_not_register_width(){
    let P::Explicit(a)=p(A::X64,&[0xf3,0x0f,0x58,0x00]) else{panic!("not projected")};
    assert_eq!(a[0],v(0,128,M::None));
    assert!(matches!(a[1],O::X86VectorMemory{bits:32,address_bits:64,broadcast:false,mask:M::None,..}));
    let P::Explicit(a)=p(A::X64,&[0xf2,0x0f,0x58,0x00]) else{panic!("not projected")};
    assert!(matches!(a[1],O::X86VectorMemory{bits:64,..}));
}
#[test]fn vex_width_and_order(){
    assert_eq!(p(A::X64,&[0xc5,0xfc,0x58,0xc1]),P::Explicit(vec![v(0,256,M::None),v(0,256,M::None),v(1,256,M::None)]));
    assert_eq!(p(A::X64,&[0xc5,0xfd,0x11,0xc1]),P::Explicit(vec![v(1,256,M::None),v(0,256,M::None)]));
}
#[test]fn evex_extended_registers_and_masks(){
    assert_eq!(p(A::X64,&[0x62,0x01,0x0c,0xc7,0x58,0xfd]),P::Explicit(vec![v(31,512,M::Zero(7)),v(30,512,M::None),v(29,512,M::None)]));
    assert_eq!(p(A::X64,&[0x62,0xf1,0x7c,0x4b,0x58,0xc0]),P::Explicit(vec![v(0,512,M::Merge(3)),v(0,512,M::None),v(0,512,M::None)]));
}
#[test]fn evex_masked_store_and_scaled_displacement(){
    let P::Explicit(a)=p(A::X64,&[0x62,0xe1,0x7c,0x49,0x11,0x40,1]) else{panic!("not projected")};
    assert!(matches!(a[0],O::X86VectorMemory{address:x::Memory{displacement:64,..},bits:512,mask:M::Merge(1),..}));
    assert_eq!(a[1],v(16,512,M::None));
}
#[test]fn evex_broadcast_and_rounding_are_distinct(){
    let P::Explicit(a)=p(A::X64,&[0x62,0xf1,0x6c,0x1b,0x58,8]) else{panic!("not projected")};
    assert_eq!(a[0],v(1,128,M::Merge(3)));
    assert!(matches!(a[2],O::X86VectorMemory{bits:32,broadcast:true,..}));
    assert_eq!(p(A::X64,&[0x62,0xf1,0x6c,0x1b,0x58,0xcb]),P::Explicit(vec![v(1,512,M::Merge(3)),v(2,512,M::None),v(3,512,M::None),O::X86VectorControl(x::VectorFpControl::NearestSae)]));
}
#[test]fn arm64_fp_register31_not_sp_or_zero(){
    assert_eq!(w(0x1e2043e0),P::Explicit(vec![f(0,32),f(31,32)]));
    assert_eq!(w(0x1e653883),P::Explicit(vec![f(3,64),f(4,64),f(5,64)]));
}
#[test]fn arm64_vector_arrangements(){
    assert_eq!(w(0x0e228420),P::Explicit(vec![av(0,64,8),av(1,64,8),av(2,64,8)]));
    assert_eq!(w(0x4ee28420),P::Explicit(vec![av(0,128,64),av(1,128,64),av(2,128,64)]));
    assert_eq!(w(0x4ea51c83),P::Explicit(vec![av(3,128,8),av(4,128,8),av(5,128,8)]));
}
#[test]fn unprojected_gather_and_empty_vector_zero(){
    assert_eq!(p(A::X64,&[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f]),P::NotProjected);
    assert_eq!(p(A::X64,&[0xc5,0xf8,0x77]),P::Explicit(vec![]));
    assert_eq!(w(0xffffffff),P::Unknown);
}
#[test]fn partial_vector_stream_never_invents_rows(){
    let p=o::decode(A::X64,0x1000,&[0xc5,0xfc,0x58,0xc1,0x62,0xf1]).unwrap();
    assert_eq!((p.consumed,p.stop,p.rows.len()),(4,o::Stop::Truncated,1));
    assert_eq!((p.rows[0].address,p.rows[0].length),(0x1000,4));
}
