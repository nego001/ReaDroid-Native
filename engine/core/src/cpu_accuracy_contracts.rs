//! 123J: fixed expected-state vectors exercising public CPU interfaces.
//! Expected values are manually specified, not obtained from the lifter,
//! decoder or executor. This is not differential testing against hardware.
use crate::{cpu_state as cpu,cpu_address_space as mem,cpu_instruction_execution as exec,
    cpu_fault_engine as fault,cpu_debugger as dbg,cpu_checkpoints as checkpoints,
    instruction_route::Architecture as A,register_alias::Storage,thumb_decode as thumb,Cancellation};
const RX:mem::Permissions=mem::Permissions{read:true,write:false,execute:true};
const RW:mem::Permissions=mem::Permissions{read:true,write:true,execute:false};
fn fixture(a:A,bytes:&[u8])->(cpu::Cpu,mem::AddressSpace){
    let mut m=mem::AddressSpace::new(a,mem::Limits{regions:4,bytes:128}).unwrap();
    m.map_bytes(0x1000,bytes,RX).unwrap();m.map_bytes(0x2000,&[7,9,11,13],RW).unwrap();
    (cpu::Cpu::new(a,0x1000).unwrap(),m)
}
fn words(w:&[u32])->Vec<u8>{w.iter().flat_map(|x|x.to_le_bytes()).collect()}
#[test]fn x86_independent_sequence(){
    let (mut c,m)=fixture(A::X86,&[0xb8,0x78,0x56,0x34,0x12,0xb4,0xaa,0x89,0xc3,0x90]);
    for (len,pc,eax,ebx) in [(5,0x1005,0x12345678,0),(2,0x1007,0x1234aa78,0),(2,0x1009,0x1234aa78,0x1234aa78),(1,0x100a,0x1234aa78,0x1234aa78)]{
        exec::step(&mut c,&m,len).unwrap();assert_eq!(c.pc(),pc);
        assert_eq!(c.read_storage(Storage::X86(0)),Ok(eax));assert_eq!(c.read_storage(Storage::X86(3)),Ok(ebx));
    }
    assert_eq!(c.flag(cpu::Flag::Zero),Ok(cpu::Bit::Unknown));
    assert_eq!(m.read(0x2000,4),Ok(&[7,9,11,13][..]));
}
#[test]fn x64_independent_sequence(){
    let (mut c,m)=fixture(A::X64,&[0x49,0xb8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x4d,0x89,0xc1,0x41,0xb8,0xef,0xcd,0xab,0x89]);
    for (len,pc,r8,r9) in [(10,0x100a,0x1122334455667788,0),(3,0x100d,0x1122334455667788,0x1122334455667788),(6,0x1013,0x89abcdef,0x1122334455667788)]{
        exec::step(&mut c,&m,len).unwrap();assert_eq!(c.pc(),pc);
        assert_eq!(c.read_storage(Storage::X86(8)),Ok(r8));assert_eq!(c.read_storage(Storage::X86(9)),Ok(r9));
    }
}
#[test]fn a32_independent_sequence(){
    let bytes=words(&[0xe3a000ff,0xe2801001,0xe2412002,0xe222300f]);
    let (mut c,m)=fixture(A::A32,&bytes);
    c.set_flag(cpu::Flag::Carry,cpu::Bit::Set).unwrap();
    for (index,value) in [(0,255),(1,256),(2,254),(3,241)]{
        exec::step(&mut c,&m,4).unwrap();assert_eq!(c.read_storage(Storage::Arm32(index)),Ok(value));
        assert_eq!(c.pc(),0x1004+u64::from(index)*4);
    }
    assert_eq!(c.flag(cpu::Flag::Carry),Ok(cpu::Bit::Set));
}
#[test]fn thumb_independent_sequence(){
    let (mut c,m)=fixture(A::Thumb,&[0x40,0xf2,0xff,0x00,0x00,0xf2,0x01,0x01,0xa1,0xf2,0x02,0x02,0,0xbf]);
    for (pc,len,index,value) in [(0x1000,4,0,255),(0x1004,4,1,256),(0x1008,4,2,254),(0x100c,2,2,254)]{
        exec::step_with_context(&mut c,&m,len,Some(thumb::Context::outside(pc))).unwrap();
        assert_eq!(c.read_storage(Storage::Arm32(index)),Ok(value));
        assert_eq!(c.pc(),u64::from(pc)+len as u64);
    }
}
#[test]fn a64_independent_sequence(){
    let bytes=words(&[0xd2801fe0,0x91000401,0xd1000822,0x11000443,0xd503201f]);
    let (mut c,m)=fixture(A::A64,&bytes);
    c.write_storage(Storage::Arm64(3),u64::MAX).unwrap();
    for (index,value) in [(0,255),(1,256),(2,254),(3,255)]{
        exec::step(&mut c,&m,4).unwrap();assert_eq!(c.read_storage(Storage::Arm64(index)),Ok(value));
        assert_eq!(c.pc(),0x1004+u64::from(index)*4);
    }
    exec::step(&mut c,&m,4).unwrap();assert_eq!(c.pc(),0x1014);
    assert_eq!(c.flag(cpu::Flag::Negative),Ok(cpu::Bit::Unknown));
}
#[test]fn fixed_negative_vectors_stop_before_mutation(){
    for (a,bytes) in [(A::X86,&[0x01,0xd8][..]),(A::X64,&[0x48,0x8b,0x03]),(A::A32,&[1,0,0xa0,0x03]),(A::Thumb,&[0x08,0xbf]),(A::A64,&[0x01,0,0,0xd4]) ]{
        let (mut c,m)=fixture(a,bytes);let old=c.clone();
        let context=if a==A::Thumb{Some(thumb::Context::outside(0x1000))}else{None};
        assert_eq!(exec::step_with_context(&mut c,&m,bytes.len(),context),Err(exec::Error::Unsupported));
        assert_eq!(c,old);assert_eq!(m.fetch(0x1000,bytes.len()),Ok(bytes));
        assert_eq!(m.read(0x2000,4),Ok(&[7,9,11,13][..]));
    }
}
#[test]fn integrated_debug_replay_and_fault_audit(){
    let (c,m)=fixture(A::X64,&[0xb8,1,0,0,0,0xb8,2,0,0,0,0x01,0xd8]);
    let e=fault::Engine::open(c,m).unwrap();
    let d=dbg::Debugger::open(e,&[5,5,2],None,Cancellation::default()).unwrap();
    let mut t=checkpoints::Timeline::open(d,checkpoints::Limits{checkpoints:4,attempts:8}).unwrap();
    let start=t.capture(1).unwrap();t.add_breakpoint(0x1005).unwrap();
    assert_eq!(t.run(1,3).unwrap().stop,dbg::Stop::Breakpoint{pc:0x1005});
    let middle=t.capture(2).unwrap();t.step(2).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(2));
    let r=t.run(3,1).unwrap();assert!(matches!(r.stop,dbg::Stop::Fault(fault::StepError::Fault(_))));
    assert_eq!(t.state().attempts,3);assert_eq!(t.state().committed,2);
    assert_eq!(t.restore(4,&start),Err(checkpoints::Error::Fault));
    let f=t.fault().unwrap();t.acknowledge_fault(4,f.attempt).unwrap();
    t.restore(5,&middle).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(1));
    assert_eq!(t.run(6,1).unwrap().stop,dbg::Stop::Breakpoint{pc:0x1005});
    t.step(6).unwrap();assert_eq!(t.cpu().read_storage(Storage::X86(0)),Ok(2));
    assert_eq!(t.state().attempts,4);assert_eq!(t.state().committed,3);
    assert_eq!(t.state().remaining_attempts,4);
    assert_eq!(t.memory().read(0x2000,4),Ok(&[7,9,11,13][..]));
}
#[test]fn independent_instances_do_not_share_cpu_or_checkpoints(){
    let (a,ma)=fixture(A::X64,&[0xb8,1,0,0,0]);let (b,mb)=fixture(A::X64,&[0xb8,2,0,0,0]);
    let make=|c,m|checkpoints::Timeline::open(dbg::Debugger::open(fault::Engine::open(c,m).unwrap(),&[5],None,Cancellation::default()).unwrap(),checkpoints::Limits{checkpoints:2,attempts:8}).unwrap();
    let mut x=make(a,ma);let mut y=make(b,mb);let h=x.capture(1).unwrap();
    x.step(1).unwrap();y.step(1).unwrap();
    assert_eq!(x.cpu().read_storage(Storage::X86(0)),Ok(1));assert_eq!(y.cpu().read_storage(Storage::X86(0)),Ok(2));
    assert_eq!(y.restore(2,&h),Err(checkpoints::Error::Foreign));
    x.restore(2,&h).unwrap();assert_eq!(x.cpu().read_storage(Storage::X86(0)),Ok(0));
    assert_eq!(y.cpu().read_storage(Storage::X86(0)),Ok(2));
}
