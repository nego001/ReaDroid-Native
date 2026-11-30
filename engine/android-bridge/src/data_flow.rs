//! NDDF host ABI. No retained pointers; output is atomic.
use negrodroid_core::{data_flow_wire as w,instruction_route::Architecture as A};
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
#[no_mangle]
pub extern "C" fn nd_df_abi_version()->i32{i32::from(w::VERSION)}
/// # Safety
/// Input/output buffers are valid, stable and nonoverlapping for this call.
#[no_mangle]
pub unsafe extern "C" fn nd_df_page(input:*const u8,len:usize,arch:u32,pc:u64,mode:u32,owner:u32,start:u32,limit:u32,out:*mut u8,cap:usize)->i32{
    let a=match arch{1=>A::X86,2=>A::X64,3=>A::A32,4=>A::Thumb,5=>A::A64,_=>return -1};
    if input.is_null()||out.is_null()||len==0||len>4096||cap==0||cap>w::MAX_OUTPUT||mode<1||mode>10||owner>4096||start>262144||limit==0||limit>128{return -1}
    catch_unwind(AssertUnwindSafe(||{
        let raw=unsafe{slice::from_raw_parts(input,len)};
        let page=match w::encode(a,pc,raw,mode as u8,owner as usize,start as usize,limit as usize){
            Ok(p)=>p,
            Err(w::Error::Local(negrodroid_core::local_def_use::Error::Budget)|w::Error::Reaching(negrodroid_core::reaching_definitions::Error::Budget)|w::Error::Liveness(negrodroid_core::register_liveness::Error::Budget))=>return -4,
            Err(_)=>return -1,
        };
        if page.len()>cap{return -2}
        unsafe{ptr::copy_nonoverlapping(page.as_ptr(),out,page.len());}page.len() as i32
    })).unwrap_or(-3)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn all_modes_and_atomic_failures(){
        let raw=[0x89,0xd8,0x48,0x89,0xc1,0xc3];let mut out=[0xa5;w::MAX_OUTPUT];
        for mode in 1..=10{
            let expected=w::encode(A::X64,0,&raw,mode,0,0,128).unwrap();
            let n=unsafe{nd_df_page(raw.as_ptr(),raw.len(),2,0,mode as u32,0,0,128,out.as_mut_ptr(),out.len())};
            assert_eq!(n,expected.len() as i32);assert_eq!(&out[..n as usize],&expected);
        }
        out.fill(0xa5);
        for (mode,cap,code) in [(257,64,-1),(1,8,-2)]{
            assert_eq!(unsafe{nd_df_page(raw.as_ptr(),raw.len(),2,0,mode,0,0,128,out.as_mut_ptr(),cap)},code);
        }
        assert!(out.iter().all(|&b|b==0xa5));
        let mut dense=Vec::new();for _ in 0..1000{dense.extend([1,0x30]);}
        assert_eq!(unsafe{nd_df_page(dense.as_ptr(),dense.len(),4,0,3,999,0,128,out.as_mut_ptr(),out.len())},-4);
        assert!(out.iter().all(|&b|b==0xa5));
        assert!(unsafe{nd_df_page(dense.as_ptr(),dense.len(),4,0,2,999,0,128,out.as_mut_ptr(),out.len())}>0);
    }
    #[test]fn concurrent_queries(){
        let threads:Vec<_>=(0..8).map(|i|std::thread::spawn(move||{
            let raw=[0x90];let mut out=[0;w::MAX_OUTPUT];
            for j in 0..32{let pc=i*4096+j*16;
                let expected=w::encode(A::X64,pc,&raw,1,0,0,1).unwrap();
                let n=unsafe{nd_df_page(raw.as_ptr(),1,2,pc,1,0,0,1,out.as_mut_ptr(),out.len())};
                assert_eq!(n,112);assert_eq!(&out[..112],&expected);
            }
        })).collect();for t in threads{t.join().unwrap();}
    }
}
