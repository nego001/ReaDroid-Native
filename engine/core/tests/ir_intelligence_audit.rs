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
