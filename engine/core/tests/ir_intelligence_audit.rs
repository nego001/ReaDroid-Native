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
