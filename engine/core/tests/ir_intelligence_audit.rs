//! Independent native-integer oracle for concrete IR and rewrite semantics.
use negrodroid_core::{ir::{Arena,Binary,Extend,Op,Shift,Type,Unary,ValueId,Width},ir_eval::{self,Bits,Value},ir_simplify};
use std::collections::BTreeMap;
fn w(n:u16)->Width{Width::new(n).unwrap()}
fn mask(n:u16)->u128{if n==128{u128::MAX}else{(1u128<<n)-1}}
fn bits(n:u16,v:u128)->Value{Value::Bits(Bits::new(w(n),(v&mask(n)).to_le_bytes()[..usize::from(n).div_ceil(8)].to_vec()).unwrap())}
fn add(a:&mut Arena,op:Op)->ValueId{let pc=0x1000+a.nodes().len() as u64;a.append(op,Some(pc)).unwrap()}
fn check(a:&Arena,inputs:&BTreeMap<u32,Value>,expected:&[(ValueId,Value)]){
    let original=ir_eval::evaluate(a,inputs,ir_eval::MAX_WORK).unwrap();
    let simplified=ir_simplify::simplify(a,2048,ir_simplify::MAX_WORK).unwrap();
    let rewritten=ir_eval::evaluate(&simplified.arena,inputs,ir_eval::MAX_WORK).unwrap();
    assert_eq!(simplified.mapping.len(),a.nodes().len());
    for (i,m) in simplified.mapping.iter().enumerate(){
        assert_eq!(m.source,a.nodes()[i].source);
        assert_eq!(original[i],rewritten[m.value.index() as usize],"rewrite node {i}");
    }
    for (id,v) in expected{assert_eq!(&original[id.index() as usize],v,"oracle node {}",id.index());}
}
fn step(x:&mut u128)->u128{*x^=*x<<13;*x^=*x>>7;*x^=*x<<17;*x}
#[test]
fn independent_arithmetic_and_rewrites(){
    let mut seed=0x123456789abcdef00123456789abcdefu128;
    for n in [1u16,2,7,8,9,16,31,32,33,63,64,65,95,127,128]{
        let m=mask(n);
        let mut a=Arena::new(256).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty:Type::Bits(w(n))});
        let y=add(&mut a,Op::Input{slot:1,ty:Type::Bits(w(n))});
        let zero=add(&mut a,Op::Constant{width:w(n),little_endian:vec![0;usize::from(n).div_ceil(8)]});
        let mut nodes=Vec::new();
        for op in [Binary::Add,Binary::Sub,Binary::Mul,Binary::And,Binary::Or,Binary::Xor,Binary::Eq,Binary::Ult]{
            nodes.push(add(&mut a,Op::Binary{op,left:x,right:y}));
        }
        let nx=add(&mut a,Op::Unary{op:Unary::Neg,value:x});
        let nnx=add(&mut a,Op::Unary{op:Unary::Neg,value:nx});
        let not=add(&mut a,Op::Unary{op:Unary::Not,value:x});
        let identity=add(&mut a,Op::Binary{op:Binary::Add,left:x,right:zero});
        let selfxor=add(&mut a,Op::Binary{op:Binary::Xor,left:x,right:x});
        let annihilator=add(&mut a,Op::Binary{op:Binary::Mul,left:y,right:zero});
        let select=add(&mut a,Op::Select{condition:nodes[7],yes:x,no:y});
        for i in 0..64{
            let p=match i{0=>0,1=>m,2=>1u128<<(n-1),_=>step(&mut seed)&m};
            let q=match i{0=>m,1=>1,2=>m,_=>step(&mut seed)&m};
            let inputs=BTreeMap::from([(0,bits(n,p)),(1,bits(n,q))]);
            let values=[bits(n,p.wrapping_add(q)),bits(n,p.wrapping_sub(q)),bits(n,p.wrapping_mul(q)),bits(n,p&q),bits(n,p|q),bits(n,p^q),Value::Bool(p==q),Value::Bool(p<q)];
            let mut expected:Vec<_>=nodes.iter().copied().zip(values).collect();
            expected.extend([(nx,bits(n,p.wrapping_neg())),(nnx,bits(n,p)),(not,bits(n,!p)),(identity,bits(n,p)),(selfxor,bits(n,0)),(annihilator,bits(n,0)),(select,bits(n,if p<q{p}else{q}))]);
            check(&a,&inputs,&expected);
        }
    }
}
#[test]
fn independent_shift_boundaries(){
    for n in [1u16,7,8,17,32,63,64,65,127,128]{
        let m=mask(n);
        let mut a=Arena::new(128).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty:Type::Bits(w(n))});
        let mut ops=Vec::new();
        for k in [0,1,n-1,n,n+1,255,65535]{
            for op in [Shift::Left,Shift::LogicalRight,Shift::ArithmeticRight,Shift::RotateLeft,Shift::RotateRight]{
                ops.push((add(&mut a,Op::Shift{op,value:x,amount:k}),op,k));
            }
        }
        for p in [0,1,m,1u128<<(n-1),0xabcdef0123456789u128&m]{
            let expected:Vec<_>=ops.iter().map(|&(id,op,k)|{
                let sign=p&(1u128<<(n-1))!=0;
                let r=k%n;
                let v=match op{
                    Shift::Left=>if k>=n{0}else{p<<k},
                    Shift::LogicalRight=>if k>=n{0}else{p>>k},
                    Shift::ArithmeticRight=>if k>=n{if sign{m}else{0}}else if sign{(p>>k)|(m^mask(n-k))}else{p>>k},
                    Shift::RotateLeft=>if r==0{p}else{(p<<r)|(p>>(n-r))},
                    Shift::RotateRight=>if r==0{p}else{(p>>r)|(p<<(n-r))},
                };
                (id,bits(n,v))
            }).collect();
            check(&a,&BTreeMap::from([(0,bits(n,p))]),&expected);
        }
    }
}
#[test]
fn independent_width_composition(){
    for n in [2u16,7,8,9,31,32,63,64,127]{
        let mut a=Arena::new(64).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty:Type::Bits(w(n))});
        let lo=add(&mut a,Op::Extract{value:x,low:0,width:w(n-1)});
        let hi=add(&mut a,Op::Extract{value:x,low:n-1,width:w(1)});
        let cat=add(&mut a,Op::Concat{high:hi,low:lo});
        let z=add(&mut a,Op::Extend{kind:Extend::Zero,value:x,width:w(n+1)});
        let s=add(&mut a,Op::Extend{kind:Extend::Sign,value:x,width:w(n+1)});
        for p in [0,1,mask(n),1u128<<(n-1)]{
            let sign=if p>>(n-1)==1{1u128<<n}else{0};
            check(&a,&BTreeMap::from([(0,bits(n,p))]),&[(lo,bits(n-1,p)),(hi,bits(1,p>>(n-1))),(cat,bits(n,p)),(z,bits(n+1,p)),(s,bits(n+1,p|sign))]);
        }
    }
}

 // Independent wide oracle: binary digits instead of the production byte arithmetic.
fn wide_value(v:&[bool])->Value{
    let mut bytes=vec![0u8;v.len().div_ceil(8)];
    for (i,&b) in v.iter().enumerate(){if b{bytes[i/8]|=1u8<<(i%8);}}
    Value::Bits(Bits::new(w(v.len() as u16),bytes).unwrap())
}
fn wide_add(p:&[bool],q:&[bool])->Vec<bool>{
    let mut carry=false;
    p.iter().zip(q).map(|(&a,&b)|{
        let out=a^b^carry;
        carry=(a&&b)||((a||b)&&carry);
        out
    }).collect()
}
fn wide_sub(p:&[bool],q:&[bool])->Vec<bool>{
    let mut borrow=false;
    p.iter().zip(q).map(|(&a,&b)|{
        let out=a^b^borrow;
        borrow=(!a&&(b||borrow))||(b&&borrow);
        out
    }).collect()
}
fn wide_mul(p:&[bool],q:&[bool])->Vec<bool>{
    let n=p.len();
    let mut columns=vec![0u32;n];
    for (i,&a) in p.iter().enumerate(){
        if a{for (j,&b) in q.iter().take(n-i).enumerate(){if b{columns[i+j]+=1;}}}
    }
    let mut carry=0u32;
    columns.into_iter().map(|v|{let sum=v+carry;carry=sum/2;sum%2!=0}).collect()
}
fn wide_pattern(n:usize,kind:usize,seed:&mut u128)->Vec<bool>{
    (0..n).map(|i|match kind{0=>false,1=>true,2=>i==0,3=>i==n-1,4=>i%2==0,5=>i%2==1,_=>step(seed)&1!=0}).collect()
}
#[test]
fn independent_wide_arithmetic_and_rewrites(){
    let mut seed=0xfedcba98765432100123456789abcdefu128;
    for n in [129u16,130,191,192,255,256,257,383,384,511,512]{
        let mut a=Arena::new(128).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty:Type::Bits(w(n))});
        let y=add(&mut a,Op::Input{slot:1,ty:Type::Bits(w(n))});
        let zero=add(&mut a,Op::Constant{width:w(n),little_endian:vec![0;usize::from(n).div_ceil(8)]});
        let one=add(&mut a,Op::Constant{width:w(n),little_endian:{let mut b=vec![0;usize::from(n).div_ceil(8)];b[0]=1;b}});
        let ids:Vec<_>=[Binary::Add,Binary::Sub,Binary::Mul,Binary::And,Binary::Or,Binary::Xor,Binary::Eq,Binary::Ult].into_iter().map(|op|add(&mut a,Op::Binary{op,left:x,right:y})).collect();
        let plus=add(&mut a,Op::Binary{op:Binary::Add,left:x,right:one});
        let twice=add(&mut a,Op::Binary{op:Binary::Add,left:plus,right:one});
        let neg=add(&mut a,Op::Unary{op:Unary::Neg,value:x});
        let double=add(&mut a,Op::Unary{op:Unary::Neg,value:neg});
        let xor=add(&mut a,Op::Binary{op:Binary::Xor,left:x,right:x});
        let annihilator=add(&mut a,Op::Binary{op:Binary::And,left:y,right:zero});
        let n=usize::from(n);
        for case in 0..16{
            let p=wide_pattern(n,case,&mut seed);
            let q=wide_pattern(n,if case<6{5-case}else{case},&mut seed);
            let z=vec![false;n];let mut two=z.clone();two[1]=true;
            let values=[wide_value(&wide_add(&p,&q)),wide_value(&wide_sub(&p,&q)),wide_value(&wide_mul(&p,&q)),
                wide_value(&p.iter().zip(&q).map(|(&a,&b)|a&b).collect::<Vec<_>>()),
                wide_value(&p.iter().zip(&q).map(|(&a,&b)|a|b).collect::<Vec<_>>()),
                wide_value(&p.iter().zip(&q).map(|(&a,&b)|a^b).collect::<Vec<_>>()),
                Value::Bool(p==q),Value::Bool(p.iter().rev().cmp(q.iter().rev()).is_lt())];
            let mut expected:Vec<_>=ids.iter().copied().zip(values).collect();
            expected.extend([(twice,wide_value(&wide_add(&p,&two))),(neg,wide_value(&wide_sub(&z,&p))),(double,wide_value(&p)),(xor,wide_value(&z)),(annihilator,wide_value(&z))]);
            check(&a,&BTreeMap::from([(0,wide_value(&p)),(1,wide_value(&q))]),&expected);
        }
    }
}
#[test]
fn independent_wide_shifts_and_composition(){
    let mut seed=0x9876543210abcdef1234567890abcdefu128;
    for n in [129u16,130,191,192,255,256,257,383,384,511,512]{
        let mut a=Arena::new(128).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty:Type::Bits(w(n))});
        let lo=add(&mut a,Op::Extract{value:x,low:0,width:w(127)});
        let hi=add(&mut a,Op::Extract{value:x,low:127,width:w(n-127)});
        let cat=add(&mut a,Op::Concat{high:hi,low:lo});
        let low=add(&mut a,Op::Extract{value:lo,low:3,width:w(65)});
        let z=add(&mut a,Op::Extend{kind:Extend::Zero,value:lo,width:w(n)});
        let s=add(&mut a,Op::Extend{kind:Extend::Sign,value:lo,width:w(n)});
        let mut ops=Vec::new();
        for k in [0,1,127,128,n-1,n,n+1,65535]{
            for op in [Shift::Left,Shift::LogicalRight,Shift::ArithmeticRight,Shift::RotateLeft,Shift::RotateRight]{
                ops.push((add(&mut a,Op::Shift{op,value:x,amount:k}),op,k));
            }
        }
        let n=usize::from(n);
        for case in 0..8{
            let p=wide_pattern(n,case,&mut seed);
            let mut zero=p[..127].to_vec();zero.resize(n,false);
            let mut sign=p[..127].to_vec();sign.resize(n,p[126]);
            let mut expected=vec![(lo,wide_value(&p[..127])),(hi,wide_value(&p[127..])),(cat,wide_value(&p)),(low,wide_value(&p[3..68])),(z,wide_value(&zero)),(s,wide_value(&sign))];
            for &(id,op,k) in &ops{
                let k=usize::from(k);
                let mut v=p.clone();
                match op{
                    Shift::Left=>{v.rotate_right(k.min(n)%n);v[..k.min(n)].fill(false);},
                    Shift::LogicalRight=>{v.rotate_left(k.min(n)%n);v[n-k.min(n)..].fill(false);},
                    Shift::ArithmeticRight=>{v.rotate_left(k.min(n)%n);v[n-k.min(n)..].fill(p[n-1]);},
                    Shift::RotateLeft=>v.rotate_right(k%n),
                    Shift::RotateRight=>v.rotate_left(k%n),
                }
                expected.push((id,wide_value(&v)));
            }
            check(&a,&BTreeMap::from([(0,wide_value(&p))]),&expected);
        }
    }
}

 // An abstract result is sound only if every concrete completion agrees.
fn assert_refinement(abstract_value:&Value,concrete_value:&Value){
    assert_eq!(abstract_value.ty(),concrete_value.ty());
    if !matches!(abstract_value,Value::Unknown(_)){assert_eq!(abstract_value,concrete_value);}
}
#[test]
fn independent_unknown_completion_soundness(){
    for n in [1u16,2,3,4]{
        let ty=Type::Bits(w(n));
        let mut a=Arena::new(64).unwrap();
        let x=add(&mut a,Op::Input{slot:0,ty});
        let y=add(&mut a,Op::Input{slot:1,ty});
        let c=add(&mut a,Op::Input{slot:2,ty:Type::Bool});
        let zero=add(&mut a,Op::Constant{width:w(n),little_endian:vec![0]});
        for op in [Binary::Add,Binary::Sub,Binary::Mul,Binary::And,Binary::Or,Binary::Xor,Binary::Eq,Binary::Ult]{
            add(&mut a,Op::Binary{op,left:x,right:y});
            add(&mut a,Op::Binary{op,left:x,right:x});
            add(&mut a,Op::Binary{op,left:x,right:zero});
        }
        let neg=add(&mut a,Op::Unary{op:Unary::Neg,value:x});
        add(&mut a,Op::Unary{op:Unary::Neg,value:neg});
        add(&mut a,Op::Select{condition:c,yes:x,no:y});
        add(&mut a,Op::Select{condition:c,yes:x,no:x});
        let rew=ir_simplify::simplify(&a,256,ir_simplify::MAX_WORK).unwrap();
        // Eight independent input-availability combinations; all possible
        // small-width concrete assignments, including both Boolean values.
        for p in 0..=mask(n){for q in 0..=mask(n){for flag in [false,true]{
            let full=BTreeMap::from([(0,bits(n,p)),(1,bits(n,q)),(2,Value::Bool(flag))]);
            let concrete=ir_eval::evaluate(&a,&full,ir_eval::MAX_WORK).unwrap();
            for available in 0..8u32{
                let partial:BTreeMap<_,_>=full.iter().filter(|(slot,_)|available&(1u32<<**slot)!=0).map(|(&k,v)|(k,v.clone())).collect();
                let before=ir_eval::evaluate(&a,&partial,ir_eval::MAX_WORK).unwrap();
                let after=ir_eval::evaluate(&rew.arena,&partial,ir_eval::MAX_WORK).unwrap();
                for (i,m) in rew.mapping.iter().enumerate(){
                    assert_refinement(&before[i],&concrete[i]);
                    assert_refinement(&after[m.value.index() as usize],&concrete[i]);
                }
            }
        }}}
    }
}
#[test]
fn independent_ssa_diamond_and_partial_registers(){
    use negrodroid_core::{instruction_route::Architecture as A,ir_constants::{self as cp,Fact},ir_ssa::{Incoming,Kind},register_alias::Storage};
    let values=[0u8,1,2,0x55,0x80,0xaa,0xfe,0xff];
    for p in values{for q in values{
        // Two paths assign EAX, which zero-extends RAX on x86-64.
        let code=[0x74,7,0xb8,p,0,0,0,0xeb,5,0xb8,q,0,0,0,0x48,0x89,0xc1];
        let a=cp::analyze(A::X64,0,&code,cp::MAX_WORK).unwrap();
        let r=a.ssa.rows.last().unwrap();
        let phi=r.inputs[0].version;
        let fact=a.fact(phi).unwrap();
        let common=!(u64::from(p)^u64::from(q));
        assert_eq!(fact,Fact{known:common,value:u64::from(p)&common});
        let Kind::Phi{block,inputs}=&a.ssa.definitions[phi.index()].kind else{panic!("expected phi")};
        assert_eq!(*block,a.ssa.graph.analysis.block_at(14).unwrap());
        assert_eq!(inputs.len(),2);
        for incoming in inputs{
            let Incoming::Predecessor{block,value}=*incoming else{panic!("unexpected external entry")};
            assert_eq!(a.ssa.blocks[block].exit[&Storage::X86(0)],value);
            assert_eq!(a.ssa.definitions[value.index()].storage,Storage::X86(0));
        }
        let output=a.fact(r.output.unwrap()).unwrap();
        assert_eq!(output.constant(u64::MAX),if p==q{Some(u64::from(p))}else{None});
        // AL and AH writes preserve all other unknown bits, then AX is copied.
        let b=cp::analyze(A::X64,0,&[0xb0,p,0xb4,q,0x66,0x89,0xc1],cp::MAX_WORK).unwrap();
        let expected=u64::from(p)|(u64::from(q)<<8);
        for (row,known,value) in [(0,0xff,u64::from(p)),(1,0xffff,expected),(2,0xffff,expected)]{
            assert_eq!(b.fact(b.ssa.rows[row].output.unwrap()).unwrap(),Fact{known,value});
        }
        for f in a.facts.iter().chain(&b.facts){assert_eq!(f.value&!f.known,0);}
    }}
}
#[test]
fn independent_ssa_opaque_and_loop_are_conservative(){
    use negrodroid_core::{instruction_route::Architecture as A,ir_constants::{self as cp,Fact},ir_ssa::Kind};
    for p in [0u8,1,2,42,127,128,254,255]{
        let opaque=cp::analyze(A::X64,0,&[0xb8,p,0,0,0,0x01,0xd8,0x48,0x89,0xc1],cp::MAX_WORK).unwrap();
        assert!(opaque.ssa.open_entries&&opaque.ssa.rows[1].barrier);
        let r=&opaque.ssa.rows[2];
        assert!(matches!(&opaque.ssa.definitions[r.inputs[0].version.index()].kind,Kind::Opaque{row:1}));
        assert_eq!(opaque.fact(r.output.unwrap()),Some(Fact::default()));
        let looped=cp::analyze(A::X64,0,&[0xb8,p,0,0,0,0x89,0xc1,0x75,0xfc],cp::MAX_WORK).unwrap();
        assert_eq!(looped.fact(looped.ssa.rows[1].output.unwrap()).unwrap().constant(0xffff_ffff),None);
    }
    assert!(matches!(cp::analyze(A::X64,0,&[0xb8,1,0,0,0],1),Err(cp::Error::Budget)));
}

 // Real instruction encodings with independently computed register results.
#[test]
fn independent_cross_architecture_immediate_moves(){
    use negrodroid_core::{instruction_route::Architecture as A,ir_lifter::{self as lift,Coverage},register_alias::Storage,thumb_decode::Context};
    for imm in [0u8,1,2,7,15,31,63,127,128,170,254,255]{
        let x=[0xb8,imm,0,0,0];
        let arm=(0xe3a00000u32|u32::from(imm)).to_le_bytes();
        let a64=(0x52800000u32|(u32::from(imm)<<5)).to_le_bytes();
        // Thumb MOVW immediate bits 7:0, other fields zero.
        let thumb=[0x40,0xf2,imm,0x00];
        for (arch,code,entry,storage,zeroed) in [
            (A::X86,&x[..],None,Storage::X86(0),0),
            (A::X64,&x[..],None,Storage::X86(0),0xffffffff00000000u64),
            (A::A32,&arm[..],None,Storage::Arm32(0),0),
            (A::A64,&a64[..],None,Storage::Arm64(0),0xffffffff00000000u64),
            (A::Thumb,&thumb[..],Some(Context::outside(0x1000)),Storage::Arm32(0),0),
        ]{
            let p=lift::lift(arch,0x1000,code,entry).unwrap();
            assert_eq!(p.consumed,code.len());assert_eq!(p.rows.len(),1);
            let r=&p.rows[0];let wr=r.write.unwrap();
            assert_eq!(r.coverage,Coverage::GprOnly);assert_eq!(r.address,0x1000);
            assert_eq!(wr.slice.storage,storage);assert_eq!(wr.slice.mask,0xffffffff);
            assert_eq!(wr.slice.zeroed,zeroed);assert!(r.inputs.is_empty());
            // Lifter provenance is the actual instruction address, not an arena index.
            assert!(r.arena.nodes().iter().all(|n|n.source==Some(0x1000)));
            check(&r.arena,&BTreeMap::new(),&[(wr.value,bits(32,u128::from(imm)))]);
        }
        let opaque=lift::lift(A::Thumb,0x1000,&thumb,None).unwrap();
        assert_eq!(opaque.rows[0].coverage,Coverage::Opaque);
        assert!(opaque.rows[0].write.is_none());
    }
}
#[test]
fn independent_arm_immediate_arithmetic(){
    use negrodroid_core::{instruction_route::Architecture as A,ir_lifter::{self as lift,Coverage},register_alias::Storage};
    for imm in [0u32,1,7,127,255]{
        // A32 immediate data processing, AL, S=0, Rn=0, Rd=1.
        for (opcode,op) in [(0u32,Binary::And),(1,Binary::Xor),(2,Binary::Sub),(4,Binary::Add),(12,Binary::Or)]{
            let word=0xe2001000u32|(opcode<<21)|imm;
            let p=lift::lift(A::A32,0x1000,&word.to_le_bytes(),None).unwrap();
            let r=&p.rows[0];let wr=r.write.unwrap();
            assert_eq!(r.coverage,Coverage::GprOnly);
            assert_eq!(r.inputs[0].storage,Storage::Arm32(0));assert_eq!(wr.slice.storage,Storage::Arm32(1));
            for x in [0u32,1,0x7fffffff,0x80000000,0xffffffff,0x12345678]{
                let expected=match op{Binary::And=>x&imm,Binary::Xor=>x^imm,Binary::Sub=>x.wrapping_sub(imm),Binary::Add=>x.wrapping_add(imm),Binary::Or=>x|imm,_=>unreachable!()};
                check(&r.arena,&BTreeMap::from([(0,bits(32,u128::from(x)))]),&[(wr.value,bits(32,u128::from(expected)))]);
            }
        }
    }
    for n in [32u16,64]{for sub in [false,true]{for shift in [0u32,12]{for imm in [0u32,1,127,4095]{
        let word=0x11000001u32|if n==64{1<<31}else{0}|if sub{1<<30}else{0}|if shift==12{1<<22}else{0}|(imm<<10);
        let p=lift::lift(A::A64,0x1000,&word.to_le_bytes(),None).unwrap();
        let r=&p.rows[0];let wr=r.write.unwrap();
        assert_eq!(r.coverage,Coverage::GprOnly);
        assert_eq!(r.inputs[0].storage,Storage::Arm64(0));assert_eq!(wr.slice.storage,Storage::Arm64(1));
        assert_eq!(wr.slice.zeroed,if n==32{0xffffffff00000000}else{0});
        let q=u128::from(imm)<<shift;
        for x in [0,1,mask(n),1u128<<(n-1),0x12345678]{
            let expected=if sub{x.wrapping_sub(q)}else{x.wrapping_add(q)};
            check(&r.arena,&BTreeMap::from([(0,bits(n,x))]),&[(wr.value,bits(n,expected))]);
        }
    }}}}
}
#[test]
fn independent_architecture_opaque_boundaries(){
    use negrodroid_core::{instruction_route::Architecture as A,ir_lifter::{self as lift,Coverage},thumb_decode::Context};
    let cases:[(A,&[u8],Option<Context>);6]=[
        (A::X86,&[0x01,0xd8],None),
        (A::X64,&[0x8b,0x03],None),
        (A::A32,&[0x01,0x00,0xa0,0x03],None),
        (A::A32,&[0x01,0x00,0xb0,0xe3],None),
        (A::A64,&[0x00,0x04,0x00,0x71],None),
        (A::Thumb,&[0x08,0xbf,0x40,0xf2,0x01,0x00],Some(Context::outside(0))),
    ];
    for (arch,code,entry) in cases{
        let p=lift::lift(arch,0,code,entry).unwrap();
        let r=p.rows.last().unwrap();
        assert_eq!(r.coverage,Coverage::Opaque);
        assert!(r.write.is_none()&&r.inputs.is_empty()&&r.arena.nodes().is_empty());
    }
}
