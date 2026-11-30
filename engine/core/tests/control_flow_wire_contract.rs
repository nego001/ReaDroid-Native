use negrodroid_core::{control_flow_wire as w,instruction_route::Architecture as A};
fn u16b(b:&[u8],p:usize)->u16{u16::from_le_bytes(b[p..p+2].try_into().unwrap())}
fn u32b(b:&[u8],p:usize)->u32{u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
fn u64b(b:&[u8],p:usize)->u64{u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
#[test]fn loop_wire_layout_and_exact_indices(){
    let x=w::encode(A::X64,0x1000,&[0x90,0x90,0x75,0xfd,0x90,0xc3]).unwrap();
    assert_eq!(&x[..8],b"NDCF\x01\x02\0\0");
    assert_eq!(u64b(&x,8),0x1000);
    assert_eq!([16,20,24,28].map(|p|u32b(&x,p)),[6,6,3,4]);
    assert_eq!(x.len(),32+3*24+4*16);
    for (i,(addr,off,len,first,rows,term,pred,val,edge,count)) in [
        (0x1000,0,1,0,1,0,0,0,0,1),(0x1001,1,3,1,2,3,1,5,1,2),(0x1004,4,2,3,2,5,0,0,3,1)
    ].into_iter().enumerate(){
        let p=32+i*24;assert_eq!(u64b(&x,p),addr);
        assert_eq!([8,10,12,14].map(|k|u16b(&x,p+k)),[off,len,first,rows]);
        assert_eq!(&x[p+16..p+20],&[term,pred,val,0]);
        assert_eq!([20,22].map(|k|u16b(&x,p+k)),[edge,count]);
    }
    for (i,(from,kind,dest,pred,val,payload)) in [(0,0,0,0,0,1),(1,1,0,1,5,1),(1,4,0,1,5,2),(2,5,6,0,0,0)].into_iter().enumerate(){
        let p=104+i*16;assert_eq!(u16b(&x,p),from);
        assert_eq!(&x[p+2..p+8],&[kind,dest,pred,val,0,0]);assert_eq!(u64b(&x,p+8),payload);
    }
}
#[test]fn wire_distinguishes_all_unresolved_destinations(){
    for (raw,pc,kind,dest,value) in [
        (vec![0xeb,0xff],0x1000,1,1,0x1001),
        (vec![0xeb,0,0x0f],0x1000,1,2,0x1002),
        (vec![0xeb,0x7f],0x1000,1,3,0x1081),
        (vec![0xeb,0xfc],0,1,5,0),
        (vec![0xc3],0,5,6,0),(vec![0xcc],0,6,7,0),(vec![0x90],0,0,9,0)
    ]{
        let x=w::encode(A::X64,pc,&raw).unwrap();
        assert_eq!(u32b(&x,24),1);assert_eq!(u32b(&x,28),1);
        assert_eq!(&x[58..64],&[kind,dest,0,0,0,0]);assert_eq!(u64b(&x,64),value);
    }
    let x=w::encode(A::A64,0,&0xd61f0000_u32.to_le_bytes()).unwrap();assert_eq!(x[59],4);
    let x=w::encode(A::A64,0,&0xffffffff_u32.to_le_bytes()).unwrap();assert_eq!(x[59],8);
}
#[test]fn partial_empty_and_unsigned_pc(){
    let x=w::encode(A::X64,0x1000,&[0x0f]).unwrap();assert_eq!(x.len(),32);assert_eq!(x[6],2);
    assert_eq!([16,20,24,28].map(|p|u32b(&x,p)),[1,0,0,0]);
    let pc=0xffff_ffff_ffff_ff00;
    let x=w::encode(A::X64,pc,&[0x90,0x0f]).unwrap();
    assert_eq!(u64b(&x,8),pc);assert_eq!(u64b(&x,32),pc);assert_eq!(x[6],2);
    assert_eq!(x[59],2);assert_eq!(u64b(&x,64),pc+1);
}
#[test]fn predicate_and_architecture_codes(){
    for (a,raw,code) in [(A::X86,vec![0x90],1),(A::X64,vec![0x90],2),(A::A32,0xe1a00000_u32.to_le_bytes().to_vec(),3),(A::Thumb,vec![0x00,0xbf],4),(A::A64,0xd503201f_u32.to_le_bytes().to_vec(),5)]{
        let x=w::encode(a,0,&raw).unwrap();assert_eq!(x[5],code);assert_eq!(x[49],if code==4{3}else{0});
        assert_eq!(x,w::encode(a,0,&raw).unwrap());
    }
    let x=w::encode(A::A64,0,&0xb4000040_u32.to_le_bytes()).unwrap();assert_eq!(x[49],2);assert_eq!(u32b(&x,28),2);
}
#[test]fn maximum_and_invalid_inputs(){
    let x=w::encode(A::X64,0,&vec![0xc3;4096]).unwrap();
    assert_eq!(u32b(&x,24),4096);assert_eq!(u32b(&x,28),4096);
    assert_eq!(x.len(),32+4096*40);assert!(x.len()<=w::MAX_OUTPUT);
    assert_eq!(u16b(&x,32+4095*24+20),4095);
    assert!(w::encode(A::X64,0,&[]).is_err());
    assert!(w::encode(A::X64,0,&vec![0;4097]).is_err());
    assert!(w::encode(A::A64,1,&[0;4]).is_err());
}
