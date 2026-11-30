//! NDOP v1 C ABI for a separate host JNI laboratory.
use negrodroid_core::{instruction_operand_wire as m, instruction_route::Architecture as A};
use std::{panic::{catch_unwind,AssertUnwindSafe},ptr,slice};
const INVALID:i32=-1;
const SHORT:i32=-2;
const PANIC:i32=-3;

#[no_mangle]
pub extern "C" fn nd_op_abi_version()->i32{ i32::from(m::VERSION) }

/// Positive byte count or -1 invalid, -2 short, -3 caught panic.
/// # Safety
/// Input and output are valid, stable, caller-owned, nonoverlapping buffers
/// of len and cap bytes respectively. No pointer is retained.
#[no_mangle]
pub unsafe extern "C" fn nd_op_decode(input:*const u8,len:usize,arch:u32,pc:u64,out:*mut u8,cap:usize)->i32{
    let arch=match arch{1=>A::X86,2=>A::X64,3=>A::A32,4=>A::Thumb,5=>A::A64,_=>return INVALID};
    if input.is_null()||out.is_null()||len==0||len>m::MAX_INPUT||cap==0||cap>m::MAX_OUTPUT{return INVALID;}
    catch_unwind(AssertUnwindSafe(||{
        let bytes=unsafe{slice::from_raw_parts(input,len)};
        let page=match m::encode(arch,pc,bytes){Ok(p)=>p,Err(_)=>return INVALID};
        if page.len()>cap{return SHORT;}
        unsafe{ptr::copy_nonoverlapping(page.as_ptr(),out,page.len());}
        page.len() as i32
    })).unwrap_or(PANIC)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn call(b:&[u8],a:u32,pc:u64,out:&mut[u8])->i32{unsafe{nd_op_decode(b.as_ptr(),b.len(),a,pc,out.as_mut_ptr(),out.len())}}
    #[test]fn all_modes_match_core(){
        assert_eq!(nd_op_abi_version(),1);
        for (id,arch,b) in [(1,A::X86,&[0x90][..]),(2,A::X64,&[0x90,0x0f][..]),(3,A::A32,&[0,0xf0,0x20,0xe3][..]),(4,A::Thumb,&[0,0xbf][..]),(5,A::A64,&[0x1f,0x20,3,0xd5][..])]{
            let expected=m::encode(arch,0,b).unwrap();let mut out=vec![0xa5;m::MAX_OUTPUT];
            assert_eq!(call(b,id,0,&mut out),expected.len() as i32);
            assert_eq!(&out[..expected.len()],expected.as_slice());assert!(out[expected.len()..].iter().all(|&x|x==0xa5));
        }
    }
    #[test]fn invalid_and_short_are_atomic(){
        let mut out=[0xa5;8];let b=[0x90];
        assert_eq!(call(&b,2,0,&mut out),SHORT);
        assert_eq!(call(&b,0,0,&mut out),INVALID);
        assert_eq!(call(&[],2,0,&mut out),INVALID);
        assert_eq!(call(&b,2,u64::MAX,&mut out),INVALID);
        assert_eq!(call(&[0,0xf0],4,0,&mut out),INVALID);
        unsafe{assert_eq!(nd_op_decode(ptr::null(),1,2,0,out.as_mut_ptr(),8),INVALID);}
        assert_eq!(out,[0xa5;8]);
    }
    #[test]fn maximum_input_page(){
        let b=vec![0x90;m::MAX_INPUT];let mut out=vec![0;m::MAX_OUTPUT];
        assert_eq!(call(&b,2,0,&mut out),(16+14*m::MAX_INPUT) as i32);
    }
    #[test]fn concurrent_calls(){
        let workers:Vec<_>=(0..8).map(|w|std::thread::spawn(move||{
            for n in 0..32{let mut out=[0;64];let pc=w*4096+n*16;
                let b=[0x90,0x0f];let expected=m::encode(A::X64,pc,&b).unwrap();
                assert_eq!(call(&b,2,pc,&mut out),expected.len() as i32);
                assert_eq!(&out[..expected.len()],expected.as_slice());}
        })).collect();for w in workers{w.join().unwrap();}
    }
}
