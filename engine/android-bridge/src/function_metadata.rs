//! NDFN v1 isolated C ABI. No retained pointers or native session state.
use negrodroid_core::{function_metadata_wire as w,instruction_route::Architecture as A};
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
#[no_mangle]
pub extern "C" fn nd_fn_abi_version()->i32{i32::from(w::VERSION)}
/// # Safety
/// Buffers are valid, caller-owned, nonoverlapping and stable for this call.
/// seeds may be null only for zero count.
#[no_mangle]
pub unsafe extern "C" fn nd_fn_page(input:*const u8,len:usize,arch:u32,pc:u64,seeds:*const u64,seed_count:usize,mode:u32,owner:u32,start:u32,limit:u32,out:*mut u8,cap:usize)->i32{
    let a=match arch{1=>A::X86,2=>A::X64,3=>A::A32,4=>A::Thumb,5=>A::A64,_=>return -1};
    if input.is_null()||out.is_null()||len==0||len>4096||seed_count>128||(seed_count>0&&seeds.is_null())||cap==0||cap>w::MAX_OUTPUT||mode<1||mode>10||owner>4096||start>196608||limit==0||limit>128{return -1}
    catch_unwind(AssertUnwindSafe(||{
        let raw=unsafe{slice::from_raw_parts(input,len)};
        let seeds=if seed_count==0{&[]}else{unsafe{slice::from_raw_parts(seeds,seed_count)}};
        let page=match w::encode(a,pc,raw,seeds,mode as u8,owner as usize,start as usize,limit as usize){Ok(p)=>p,Err(_)=>return -1};
        if page.len()>cap{return -2}
        unsafe{ptr::copy_nonoverlapping(page.as_ptr(),out,page.len());}
        page.len() as i32
    })).unwrap_or(-3)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn exact_modes_and_atomic_failure(){
        let b=[0xe8,1,0,0,0,0xc3,0xc3];let seeds=[0u64];let mut out=[0xa5;w::MAX_OUTPUT];
        for mode in 1..=10{
            let expected=w::encode(A::X64,0,&b,&seeds,mode,0,0,128).unwrap();
            let n=unsafe{nd_fn_page(b.as_ptr(),b.len(),2,0,seeds.as_ptr(),1,mode as u32,0,0,128,out.as_mut_ptr(),out.len())};
            assert_eq!(n,expected.len() as i32);assert_eq!(&out[..n as usize],&expected);
        }
        out.fill(0xa5);
        for (count,mode,cap,expected) in [(129,1,72,-1),(1,257,72,-1),(1,1,8,-2)]{
            assert_eq!(unsafe{nd_fn_page(b.as_ptr(),b.len(),2,0,seeds.as_ptr(),count,mode,0,0,128,out.as_mut_ptr(),cap)},expected);
        }
        assert!(out.iter().all(|&v|v==0xa5));
    }
    #[test]fn empty_seeds_and_concurrent_queries(){
        let threads:Vec<_>=(0..8).map(|i|std::thread::spawn(move||{
            for j in 0..32{let pc=i*4096+j*16;let b=[0x90];let mut out=[0;72];
                assert_eq!(unsafe{nd_fn_page(b.as_ptr(),1,2,pc,ptr::null(),0,1,0,0,1,out.as_mut_ptr(),72)},72);
                assert_eq!(&out[..],w::encode(A::X64,pc,&b,&[],1,0,0,1).unwrap().as_slice());
            }
        })).collect();for t in threads{t.join().unwrap();}
    }
}
