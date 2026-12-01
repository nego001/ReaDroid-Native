//! NDIR v1 C ABI: synchronous read-only queries, no retained pointers.
use negrodroid_core::{ir_wire as w,ir_ssa,ir_constants,ir_simplify,ir,ir_eval,instruction_route::Architecture as A};
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
#[no_mangle]
pub extern "C" fn nd_ir_abi_version()->i32{1}
/// # Safety
/// Input and output buffers must be valid, stable and nonoverlapping.
#[no_mangle]
pub unsafe extern "C" fn nd_ir_page(input:*const u8,len:usize,arch:u32,pc:u64,mode:u32,owner:u32,start:u32,limit:u32,out:*mut u8,cap:usize)->i32{
    let a=match arch{1=>A::X86,2=>A::X64,3=>A::A32,4=>A::Thumb,5=>A::A64,_=>return -1};
    if input.is_null()||out.is_null()||len==0||len>4096||cap==0||cap>w::MAX_OUTPUT||
        !(1..=8).contains(&mode)||owner>262144||start>262144||limit==0||limit>128||
        (matches!(mode,1|2|8)&&owner!=0){return -1}
    catch_unwind(AssertUnwindSafe(||{
        let raw=unsafe{slice::from_raw_parts(input,len)};
        let page=match w::encode(a,pc,raw,mode as u8,owner as usize,start as usize,limit as usize){
            Ok(p)=>p,
            Err(w::Error::Ssa(ir_ssa::Error::Budget)|
                w::Error::Constant(ir_constants::Error::Budget|ir_constants::Error::Ssa(ir_ssa::Error::Budget)|ir_constants::Error::Eval(ir_eval::Error::Budget))|
                w::Error::Simplify(ir_simplify::Error::Budget|ir_simplify::Error::Ir(ir::Error::Budget)|ir_simplify::Error::Eval(ir_eval::Error::Budget)))=>return -4,
            Err(w::Error::Query)=>return -1,
            Err(_)=>return -5,
        };
        if page.len()>cap{return -2}
        unsafe{ptr::copy_nonoverlapping(page.as_ptr(),out,page.len());}
        page.len() as i32
    })).unwrap_or(-3)
}
#[cfg(test)]
mod tests{
    use super::*;
    const RAW:[u8;8]=[0xb8,42,0,0,0,0x48,0x89,0xc1];
    #[test]fn parity_all_modes(){
        assert_eq!(nd_ir_abi_version(),1);
        let mut out=[0xa5;w::MAX_OUTPUT];
        for mode in 1..=8{
            let expected=w::encode(A::X64,0,&RAW,mode,0,0,128).unwrap();
            let n=unsafe{nd_ir_page(RAW.as_ptr(),RAW.len(),2,0,mode as u32,0,0,128,out.as_mut_ptr(),out.len())};
            assert_eq!(n,expected.len() as i32);assert_eq!(&out[..n as usize],&expected);
            assert!(out[n as usize..].iter().all(|&b|b==0xa5));
            out.fill(0xa5);
        }
    }
    #[test]fn atomic_rejection(){
        let mut out=[0xa5;w::MAX_OUTPUT];
        for (arch,mode,owner,start,limit,cap,expected) in [
            (0,1,0,0,1,64,-1),(2,257,0,0,1,64,-1),(2,1,1,0,1,64,-1),
            (2,1,0,3,1,64,-1),(2,1,0,0,129,64,-1),(2,1,0,0,1,63,-2),
            (2,5,2,0,1,64,-1),(2,1,0,0,1,w::MAX_OUTPUT+1,-1)]{
            let n=unsafe{nd_ir_page(RAW.as_ptr(),RAW.len(),arch,0,mode,owner,start,limit,out.as_mut_ptr(),cap)};
            assert_eq!(n,expected);assert!(out.iter().all(|&b|b==0xa5));
        }
        assert_eq!(unsafe{nd_ir_page(ptr::null(),8,2,0,1,0,0,1,out.as_mut_ptr(),out.len())},-1);
        assert_eq!(unsafe{nd_ir_page(RAW.as_ptr(),8,2,0,1,0,0,1,ptr::null_mut(),out.len())},-1);
    }
    #[test]fn independent_concurrent_queries(){
        let workers:Vec<_>=(0..8).map(|i|std::thread::spawn(move||{
            let mut out=[0;w::MAX_OUTPUT];
            for j in 0..32{
                let pc=i*4096+j*16;
                let expected=w::encode(A::X64,pc,&RAW,1,0,1,1).unwrap();
                let n=unsafe{nd_ir_page(RAW.as_ptr(),RAW.len(),2,pc,1,0,1,1,out.as_mut_ptr(),out.len())};
                assert_eq!(n,184);assert_eq!(&out[..184],&expected);
            }
        })).collect();
        for t in workers{t.join().unwrap();}
    }
}
