//! NDXR v1 host C ABI; output is committed only after successful encoding.
use negrodroid_core::{cross_reference_wire as w,instruction_route::Architecture as A};
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
#[no_mangle]
pub extern "C" fn nd_xr_abi_version()->i32{i32::from(w::VERSION)}
/// # Safety
/// Input and output are caller-owned, stable, nonoverlapping valid buffers.
#[no_mangle]
pub unsafe extern "C" fn nd_xr_page(input:*const u8,len:usize,arch:u32,pc:u64,mode:u32,segment:u32,key:u64,start:u32,limit:u32,out:*mut u8,cap:usize)->i32{
    let a=match arch{1=>A::X86,2=>A::X64,3=>A::A32,4=>A::Thumb,5=>A::A64,_=>return -1};
    if input.is_null()||out.is_null()||len==0||len>w::MAX_INPUT||cap==0||cap>w::MAX_OUTPUT||mode>6||segment>6||limit==0||limit>128||start>36864{return -1}
    catch_unwind(AssertUnwindSafe(||{
        let raw=unsafe{slice::from_raw_parts(input,len)};
        let page=match w::encode(a,pc,raw,mode as u8,segment as u8,key,start as usize,limit as usize){Ok(p)=>p,Err(_)=>return -1};
        if page.len()>cap{return -2}
        unsafe{ptr::copy_nonoverlapping(page.as_ptr(),out,page.len());}
        page.len() as i32
    })).unwrap_or(-3)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn parity_and_atomic_failure(){
        assert_eq!(nd_xr_abi_version(),1);
        let b=[0xeb,0xfe];let expected=w::encode(A::X64,0,&b,3,0,0,0,1).unwrap();
        let mut out=[0xa5;w::MAX_OUTPUT];
        let call=|o:&mut[u8],mode,limit|unsafe{nd_xr_page(b.as_ptr(),b.len(),2,0,mode,0,0,0,limit,o.as_mut_ptr(),o.len())};
        assert_eq!(call(&mut out[..8],3,1),-2);assert_eq!(call(&mut out,3,129),-1);assert_eq!(call(&mut out,259,1),-1);
        assert!(out.iter().all(|&v|v==0xa5));assert_eq!(call(&mut out,3,1),expected.len() as i32);assert_eq!(&out[..expected.len()],&expected);
        assert!(out[expected.len()..].iter().all(|&v|v==0xa5));
    }
    #[test]fn concurrent_queries(){
        let workers:Vec<_>=(0..8).map(|i|std::thread::spawn(move||{
            let b=[0xeb,0xfe];let mut out=[0;w::MAX_OUTPUT];
            for j in 0..32{let pc=i*4096+j*16;
                let expected=w::encode(A::X64,pc,&b,3,0,pc,0,1).unwrap();
                let n=unsafe{nd_xr_page(b.as_ptr(),2,2,pc,3,0,pc,0,1,out.as_mut_ptr(),out.len())};
                assert_eq!(n,96);assert_eq!(&out[..96],&expected);
            }
        })).collect();for t in workers{t.join().unwrap();}
    }
}
