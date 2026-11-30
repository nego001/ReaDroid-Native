//! Declared symbol C ABI. Caller-owned snapshot and output, no retained handles.
use negrodroid_core::symbol_navigation_wire as w;
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
const INVALID:i32=-1;
const SHORT:i32=-2;
const PANIC:i32=-3;
#[no_mangle]
pub extern "C" fn nd_sym_abi_version()->i32{i32::from(w::VERSION)}
unsafe fn encode(input:*const u8,len:usize,out:*mut u8,cap:usize,f:impl FnOnce(&[u8])->std::io::Result<Vec<u8>>)->i32{
    if input.is_null()||out.is_null()||len==0||len>negrodroid_core::symbol_navigation::MAX_INPUT||cap==0||cap>w::MAX_OUTPUT{return INVALID}
    catch_unwind(AssertUnwindSafe(||{
        let bytes=unsafe{slice::from_raw_parts(input,len)};
        let wire=match f(bytes){Ok(v)=>v,Err(_)=>return INVALID};
        if wire.len()>cap{return SHORT}
        unsafe{ptr::copy_nonoverlapping(wire.as_ptr(),out,wire.len());}
        wire.len() as i32
    })).unwrap_or(PANIC)
}
/// # Safety
/// Valid nonoverlapping stable input/output buffers of len/cap bytes.
#[no_mangle]
pub unsafe extern "C" fn nd_sym_catalog(input:*const u8,len:usize,out:*mut u8,cap:usize)->i32{
    unsafe{encode(input,len,out,cap,w::catalog)}
}
/// # Safety
/// Valid nonoverlapping stable input/output buffers of len/cap bytes.
#[no_mangle]
pub unsafe extern "C" fn nd_sym_page(input:*const u8,len:usize,format:u32,table:u32,start:u64,limit:u32,out:*mut u8,cap:usize)->i32{
    if !(1..=2).contains(&format)||limit==0||limit>128{return INVALID}
    unsafe{encode(input,len,out,cap,|b|w::page(b,format as u8,table,start,limit as usize))}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->Vec<u8>{
        let mut b=vec![0;512];
        b[..2].copy_from_slice(b"MZ");b[60]=64;
        b[64..68].copy_from_slice(b"PE\0\0");b[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        b[70]=1;b[84]=112;b[86]=2;
        let o=88;b[o..o+2].copy_from_slice(&0x20bu16.to_le_bytes());
        for (at,val) in [(32,4096u32),(36,512),(56,4096),(60,512)]{b[o+at..o+at+4].copy_from_slice(&val.to_le_bytes());}
        b
    }
    #[test]fn catalog_exact_and_short_atomic(){
        let b=fixture();let expected=w::catalog(&b).unwrap();let mut o=[0xa5;64];
        assert_eq!(nd_sym_abi_version(),1);
        assert_eq!(unsafe{nd_sym_catalog(b.as_ptr(),b.len(),o.as_mut_ptr(),1)},SHORT);
        assert_eq!(o,[0xa5;64]);
        assert_eq!(unsafe{nd_sym_catalog(b.as_ptr(),b.len(),o.as_mut_ptr(),64)},expected.len() as i32);
        assert_eq!(&o[..expected.len()],expected);assert!(o[expected.len()..].iter().all(|v|*v==0xa5));
    }
    #[test]fn rejected_requests_leave_output_untouched(){
        let b=fixture();let mut o=[0xa5;64];
        assert_eq!(unsafe{nd_sym_catalog(ptr::null(),1,o.as_mut_ptr(),64)},INVALID);
        assert_eq!(unsafe{nd_sym_catalog(b.as_ptr(),negrodroid_core::symbol_navigation::MAX_INPUT+1,o.as_mut_ptr(),64)},INVALID);
        assert_eq!(unsafe{nd_sym_page(b.as_ptr(),b.len(),1,0,0,1,o.as_mut_ptr(),64)},INVALID);
        assert_eq!(unsafe{nd_sym_page(b.as_ptr(),b.len(),2,0,0,129,o.as_mut_ptr(),64)},INVALID);
        assert_eq!(o,[0xa5;64]);
    }
}
