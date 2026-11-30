use negrodroid_core::{instruction_operands as o,instruction_route::Architecture as A,a32_decode as a,aarch64_decode as z,thumb_decode as t};
use o::{Operand as O,Register as R,Projection as P,Target,IndexMode as I,Arm32Offset as Off};
fn p(a:A,pc:u64,b:&[u8])->P{o::decode(a,pc,b).unwrap().rows.remove(0).operands}
fn word(a:A,w:u32)->P{p(a,0,&w.to_le_bytes())}
fn r(n:u8)->O{O::Register(R::Arm32(n))}
fn zreg(index:u8,wide:bool)->O{O::Register(R::Arm64(z::Register::General{index,wide}))}
fn mem(base:u8,n:i32,bits:u8,index:I)->O{O::Arm32Memory{base,offset:Off::Immediate(n),bits,index}}
#[test]fn branch_coordinates_all_modes(){
    for (arch,bytes,target) in [(A::X86,&[0xeb,0][..],0x1002),(A::X64,&[0xeb,0][..],0x1002),(A::A32,&[0,0,0,0xea][..],0x1008),(A::Thumb,&[0,0xe0][..],0x1004),(A::A64,&[0,0,0,0x14][..],0x1000)] {
        assert_eq!(p(arch,0x1000,bytes),P::Explicit(vec![O::Target(Target::Address(target))]));
    }
}
#[test]fn branch_overflow_is_not_address_zero(){
    assert_eq!(word(A::A64,0x17ffffff),P::Explicit(vec![O::Target(Target::Overflow)]));
    assert_eq!(word(A::A32,0xeafffffd),P::Explicit(vec![O::Target(Target::Overflow)]));
}
#[test]fn a32_shift_and_register_shift(){
    assert_eq!(word(A::A32,0xe1a00081),P::Explicit(vec![r(0),O::Arm32Shifted{register:1,shift:a::Shift::Lsl(1)}]));
    assert_eq!(word(A::A32,0xe1a00211),P::Explicit(vec![r(0),O::Arm32RegisterShifted{register:1,shift:a::ShiftKind::Lsl,amount_register:2}]));
}
#[test]fn a32_memory_modes(){
    assert_eq!(word(A::A32,0xe5910004),P::Explicit(vec![r(0),mem(1,4,32,I::Offset)]));
    assert_eq!(word(A::A32,0xe5310004),P::Explicit(vec![r(0),mem(1,-4,32,I::PreWriteback)]));
    assert_eq!(word(A::A32,0xe4910004),P::Explicit(vec![r(0),mem(1,4,32,I::PostWriteback)]));
    assert_eq!(word(A::A32,0xe7910102),P::Explicit(vec![r(0),O::Arm32Memory{base:1,offset:Off::Register{register:2,add:true,shift:a::Shift::Lsl(2)},bits:32,index:I::Offset}]));
}
#[test]fn thumb_shift_and_literal(){
    assert_eq!(p(A::Thumb,0,&[0x48,0]),P::Explicit(vec![r(0),O::ThumbShifted{register:1,shift:t::ShiftKind::Lsl,amount:1}]));
    assert_eq!(p(A::Thumb,0x1002,&[1,0x48]),P::Explicit(vec![r(0),O::LiteralMemory{target:Target::Address(0x1008),bits:32}]));
}
#[test]fn thumb_memory_and_stack_list(){
    assert_eq!(p(A::Thumb,0,&[0x48,0x68]),P::Explicit(vec![r(0),mem(1,4,32,I::Offset)]));
    assert_eq!(p(A::Thumb,0,&[3,0xb5]),P::Explicit(vec![O::RegisterList{mask:0x4003}]));
}
#[test]fn a64_branch_register_and_width(){
    assert_eq!(word(A::A64,0xd65f03c0),P::Explicit(vec![zreg(30,true)]));
    assert_eq!(word(A::A64,0xb4000001),P::Explicit(vec![zreg(1,true),O::Target(Target::Address(0))]));
}
#[test]fn a64_memory_and_sp(){
    let sp=z::Register::StackPointer{wide:true};
    assert_eq!(word(A::A64,0xf94007e0),P::Explicit(vec![zreg(0,true),O::Arm64Memory{base:sp,displacement:8,bits:64,scaled:true,pair:false}]));
    assert_eq!(word(A::A64,0xf85f83e0),P::Explicit(vec![zreg(0,true),O::Arm64Memory{base:sp,displacement:-8,bits:64,scaled:false,pair:false}]));
    assert_eq!(word(A::A64,0xa94007e0),P::Explicit(vec![zreg(0,true),zreg(1,true),O::Arm64Memory{base:sp,displacement:0,bits:64,scaled:true,pair:true}]));
}
#[test]fn a64_shift_and_register31(){
    assert_eq!(word(A::A64,0x8b02043f),P::Explicit(vec![O::Register(R::Arm64(z::Register::Zero{wide:true})),zreg(1,true),O::Arm64Shifted{register:z::Register::General{wide:true,index:2},shift:z::Shift::Lsl,amount:1}]));
}
#[test]fn projection_does_not_guess_vector_operands(){
    assert_eq!(p(A::X64,0,&[0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f]),P::NotProjected);
    assert_eq!(word(A::A64,0xffffffff),P::Unknown);
}
