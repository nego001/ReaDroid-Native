//! Independent NDIR v1 consumer. No dependency on production record helpers.
use negrodroid_core::{instruction_route::Architecture as A,ir_wire};
const END:u32=u32::MAX;
fn u(b:&[u8],o:usize)->u32{u32::from_le_bytes(b[o..o+4].try_into().unwrap())}
fn q(b:&[u8],o:usize)->u64{u64::from_le_bytes(b[o..o+8].try_into().unwrap())}
fn all(arch:A,pc:u64,code:&[u8],mode:u8,owner:usize,limit:usize)->Vec<Vec<u8>>{
    let mut start=0usize;let mut out=Vec::new();let mut metadata=None;
    loop{
        let p=ir_wire::encode(arch,pc,code,mode,owner,start,limit).unwrap();
        assert_eq!(&p[..5],b"NDIR\x01");assert_eq!(p[7],mode);
        assert_eq!(q(&p,8),pc);assert_eq!(u(&p,16) as usize,code.len());
        assert_eq!(u(&p,36) as usize,owner);assert_eq!(u(&p,40) as usize,start);
        assert_eq!(u(&p,60),0);assert!(u(&p,56)<=1);
        let total=u(&p,44) as usize;let count=u(&p,48) as usize;
        let m=(p[5],p[6],u(&p,20),u(&p,24),u(&p,28),u(&p,32),total,u(&p,56));
        if let Some(prev)=metadata{assert_eq!(prev,m);}else{metadata=Some(m);}
        assert!(start<=total);assert_eq!(count,limit.min(total-start));
        assert_eq!(p.len(),64+120*count);assert!(p.len()<=15424);
        for r in p[64..].chunks_exact(120){
            assert_eq!(u(r,0) as usize,out.len());
            out.push(r.to_vec());
        }
        let next=u(&p,52);
        if next==END{assert_eq!(out.len(),total);break;}
        assert!(count>0);assert_eq!(next as usize,start+count);start=next as usize;
    }
    // Terminal empty page is valid; a cursor past the end must fail.
    let p=ir_wire::encode(arch,pc,code,mode,owner,out.len(),limit).unwrap();
    assert_eq!(p.len(),64);assert_eq!(u(&p,48),0);assert_eq!(u(&p,52),END);
    assert!(matches!(ir_wire::encode(arch,pc,code,mode,owner,out.len()+1,limit),Err(ir_wire::Error::Query)));
    out
}
#[test]
fn ndir_cross_mode_referential_integrity(){
    let cases:[(A,&[u8]);7]=[
        (A::X64,&[0xb8,42,0,0,0,0xb4,7,0x48,0x89,0xc1]),
        (A::X64,&[0x74,7,0xb8,10,0,0,0,0xeb,5,0xb8,11,0,0,0,0x48,0x89,0xc1]),
        (A::X64,&[0xb8,1,0,0,0,0x01,0xd8,0x48,0x89,0xc1]),
        (A::X86,&[0xb8,3,0,0,0,0x89,0xc1]),
        (A::A32,&[0x0a,0x00,0xa0,0xe3,0x14,0x10,0x80,0xe2]),
        (A::A64,&[0x20,0x00,0x80,0x52,0x01,0x04,0x00,0x11]),
        (A::Thumb,&[0x40,0xf2,1,0,0,0xbf]),
    ];
    for (arch,code) in cases{
        let pc=0x1000;
        let rows=all(arch,pc,code,1,0,1);
        let defs=all(arch,pc,code,2,0,2);
        let facts=all(arch,pc,code,8,0,3);
        assert_eq!(defs.len(),facts.len());
        assert_eq!(rows,all(arch,pc,code,1,0,128));
        assert_eq!(defs,all(arch,pc,code,2,0,128));
        assert_eq!(facts,all(arch,pc,code,8,0,128));
        let mut address=pc;
        for (i,r) in rows.iter().enumerate(){
            assert_eq!(q(r,32),address);address+=q(r,40);
            assert!(q(r,40)>0);assert!(r[56..].iter().all(|&x|x==0));
            let b=all(arch,pc,code,4,i,1);
            let original=all(arch,pc,code,5,i,1);
            let simplified=all(arch,pc,code,6,i,2);
            let mapping=all(arch,pc,code,7,i,1);
            assert_eq!(b.len(),u(r,20) as usize);
            assert_eq!(original.len(),u(r,16) as usize);
            assert_eq!(mapping.len(),original.len());
            for binding in &b{
                let d=&defs[u(binding,8) as usize];
                assert_eq!(u(binding,4),u(d,4));
                assert_ne!(q(binding,32),0);
            }
            for nodes in [&original,&simplified]{
                for (j,n) in nodes.iter().enumerate(){
                    assert_eq!(u(n,28),1);assert_eq!(q(n,32),q(r,32));
                    for offset in [12,16,20]{let id=u(n,offset);assert!(id==END||(id as usize)<j);}
                    if u(n,4)==1{assert!((u(n,24) as usize)<b.len());}
                    if u(n,4)==2{
                        let len=u(n,24) as usize;assert_eq!(len,(u(n,8) as usize).div_ceil(8));
                        assert!(n[56+len..].iter().all(|&x|x==0));
                    }
                }
            }
            for (j,m) in mapping.iter().enumerate(){
                let n=&simplified[u(m,4) as usize];
                assert_eq!(u(&original[j],8),u(n,8));
                assert_eq!(u(m,12),1);assert_eq!(q(m,32),q(r,32));
            }
            let output=u(r,12);
            if output!=END{
                let d=&defs[output as usize];
                assert_eq!(u(d,8),2);assert_eq!(u(d,12) as usize,i);
                assert!((u(d,16) as usize)<original.len());
                assert_eq!(q(d,32)&q(d,40),0);
                assert_eq!(u(&original[u(d,16) as usize],8),q(d,32).count_ones());
            }
        }
        for (i,d) in defs.iter().enumerate(){
            assert_eq!(u(d,4),u(&facts[i],4));
            assert_eq!(q(&facts[i],40)&!q(&facts[i],32),0);
            match u(d,8){
                1=>{
                    let inputs=all(arch,pc,code,3,i,1);
                    assert_eq!(inputs.len(),u(d,24) as usize);
                    for p in inputs{
                        if u(&p,4)==0{assert_eq!(u(&p,8),END);assert_eq!(u(&p,12),END);}
                        else{assert_eq!(u(&p,4),1);assert_eq!(u(&defs[u(&p,12) as usize],4),u(d,4));}
                    }
                },
                2=>{let previous=u(d,20);if previous!=END{assert_eq!(u(&defs[previous as usize],4),u(d,4));}},
                3=>assert_eq!(q(&facts[i],32),0),
                _=>panic!("invalid definition kind"),
            }
        }
    }
}
#[test]
fn ndir_large_pagination_and_invalid_query_matrix(){
    let code=vec![0x90;257];
    let rows=all(A::X64,0x1000,&code,1,0,128);
    assert_eq!(rows.len(),257);
    assert_eq!(rows,all(A::X64,0x1000,&code,1,0,17));
    for (mode,owner,start,limit) in [(0,0,0,1),(9,0,0,1),(1,1,0,1),(1,0,0,0),(1,0,0,129),(1,0,258,1),(3,0,0,1),(5,257,0,1)]{
        assert!(matches!(ir_wire::encode(A::X64,0x1000,&code,mode,owner,start,limit),Err(ir_wire::Error::Query)));
    }
}
