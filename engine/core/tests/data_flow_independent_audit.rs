use negrodroid_core::{instruction_route::Architecture as A,register_alias::Storage as S,local_def_use as l,reaching_definitions as d,register_liveness as v};
use std::collections::BTreeMap;

// Independent per-bit oracle: each instruction assigns exact provenance
// to a subset of RAX. The final read must reconstruct every one of 64 bits.
const WRITES:[(&[u8],u64,u64);4]=[
    (&[0xb0,1],0xff,0),
    (&[0xb4,2],0xff00,0),
    (&[0x66,0xb8,3,0],0xffff,0),
    (&[0xb8,4,0,0,0],0xffffffff,0xffffffff00000000),
];
#[test]fn exhaustive_partial_write_sequences(){
    for sequence in 0..256usize{
        let mut code=vec![0x48,0x89,0xd8]; // initial RAX definition from RBX
        let mut expected=[(0usize,false);64];
        for row in 1..=4{
            let (bytes,write,zero)=WRITES[(sequence>>((row-1)*2))&3];
            code.extend_from_slice(bytes);
            for (bit,origin) in expected.iter_mut().enumerate(){
                let b=1u64<<bit;
                if (write|zero)&b!=0{*origin=(row,zero&b!=0);}
            }
        }
        code.extend([0x48,0x89,0xc1,0xc3]);
        let mut oracle=BTreeMap::<usize,(u64,u64)>::new();
        for (bit,(row,zero)) in expected.into_iter().enumerate(){
            let x=oracle.entry(row).or_default();x.0|=1u64<<bit;if zero{x.1|=1u64<<bit;}
        }
        let local=l::analyze(A::X64,0,&code).unwrap();
        let reached=d::analyze(A::X64,0,&code).unwrap();
        let mut observed=BTreeMap::new();
        for link in local.incoming(5){
            assert_eq!(link.storage,S::X86(0));
            let l::Origin::Instruction(row)=link.origin else{panic!("unexpected origin")};
            assert!(observed.insert(row,(link.mask,link.zeroed)).is_none());
        }
        assert_eq!(observed,oracle,"local sequence {sequence}");
        observed.clear();
        for link in reached.incoming(5){
            assert_eq!(link.fact.storage,S::X86(0));
            let d::Origin::Instruction(row)=link.fact.origin else{panic!("unexpected origin")};
            assert!(observed.insert(row,(link.fact.mask,link.fact.zeroed)).is_none());
        }
        assert_eq!(observed,oracle,"reaching sequence {sequence}");
        let live=v::analyze(A::X64,0,&code).unwrap();
        // No read of old RAX in the write sequence; final full read is live.
        let mut live_mask=u64::MAX;
        for row in (1..=4).rev(){
            let (_,write,zero)=WRITES[(sequence>>((row-1)*2))&3];
            let actual=live.rows[row].after.iter().find(|r|r.storage==S::X86(0)).map_or(0,|r|r.mask);
            assert_eq!(actual,live_mask,"after sequence {sequence} row {row}");
            live_mask&=!(write|zero);
            let actual=live.rows[row].before.iter().find(|r|r.storage==S::X86(0)).map_or(0,|r|r.mask);
            assert_eq!(actual,live_mask,"before sequence {sequence} row {row}");
        }
    }
}

#[test]fn opaque_indirect_transfer_never_carries_provenance(){
    // MOV EAX, 1; JMP RDX; MOV ECX,EAX. Current CFG is incomplete for
    // indirect x86 transfers; do not claim the prior RAX definition survives.
    let bytes=[0xb8,1,0,0,0,0xff,0xe2,0x89,0xc1];
    let local=l::analyze(A::X64,0,&bytes).unwrap();
    assert_eq!(local.incoming(2)[0].origin,l::Origin::Opaque(1));
    let reached=d::analyze(A::X64,0,&bytes).unwrap();
    assert_eq!(reached.incoming(2)[0].fact.origin,d::Origin::Opaque(1));
    let live=v::analyze(A::X64,0,&bytes).unwrap();
    assert!(live.rows[1].opaque);
    assert_eq!(live.rows[1].before.len(),16);
}
