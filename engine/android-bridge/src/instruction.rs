//! Versioned read-only x86 instruction page C ABI, not wired to JNI.
//! No host instruction execution, file access, or modification.
use negrodroid_core::x86_decode::{self, Mode, Stop, MAX_BYTES};
use std::{panic::{catch_unwind, AssertUnwindSafe}, ptr, slice};

const HEADER: usize = 16;
const ROW_HEADER: usize = 9;
// Each instruction uses at least one input byte. Sum of payload lengths <= MAX_BYTES.
const MAX_OUTPUT: usize = HEADER + MAX_BYTES * (ROW_HEADER + 1);
const INVALID: i32 = -1;
const SHORT: i32 = -2;
const PANIC: i32 = -3;

#[no_mangle]
pub extern "C" fn nd_x86_abi_version() -> i32 { 1 }

fn encode(mode: Mode, pc: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
    let page = x86_decode::decode(mode, pc, input).map_err(|_| INVALID)?;
    let (stop, offset) = match page.stop {
        Stop::Complete => (0u8, page.consumed),
        Stop::Unsupported { offset } => (1, offset),
        Stop::Truncated { offset } => (2, offset),
    };
    if offset != page.consumed || offset > input.len() ||
        (stop == 0) != (offset == input.len()) || page.instructions.len() > offset {
        return Err(INVALID);
    }
    let mut out = Vec::with_capacity(HEADER + ROW_HEADER * page.instructions.len() + offset);
    out.extend_from_slice(b"NDIX");
    out.push(1);
    out.push(match mode { Mode::X86 => 32, Mode::X64 => 64 });
    out.push(stop);
    out.push(0); // reserved
    out.extend_from_slice(&(offset as u32).to_le_bytes());
    out.extend_from_slice(&(page.instructions.len() as u32).to_le_bytes());
    let mut position = 0usize;
    for i in page.instructions {
        let n = i.bytes.len();
        if !(1..=15).contains(&n) || n > offset - position ||
            i.address != pc.checked_add(position as u64).ok_or(INVALID)? ||
            i.bytes.as_slice() != &input[position..position+n] {
            return Err(INVALID);
        }
        out.extend_from_slice(&i.address.to_le_bytes());
        out.push(n as u8);
        out.extend_from_slice(&i.bytes);
        position += n;
    }
    if position != offset || out.len() > MAX_OUTPUT { return Err(INVALID); }
    Ok(out)
}

/// Writes a binary NDIX v1 page; return byte count, or -1 invalid / -2 short / -3 panic.
/// No NUL terminator. A partial decode is a successful page with a nonzero stop field.
/// Output remains untouched on invalid input, insufficient capacity, or caught panic.
/// # Safety
/// Input must point to len readable, stable bytes. Output must point to cap writable
/// bytes, with valid nonoverlapping allocations for the entire call. No retained pointers.
/// Caller controls authorized input bytes; pc is a logical decode coordinate, not a pointer.
#[no_mangle]
pub unsafe extern "C" fn nd_x86_decode_page(
    input: *const u8, len: usize, mode_bits: u32, pc: u64,
    out: *mut u8, cap: usize,
) -> i32 {
    let mode = match mode_bits { 32 => Mode::X86, 64 => Mode::X64, _ => return INVALID };
    if input.is_null() || out.is_null() || len == 0 || len > MAX_BYTES ||
        cap == 0 || cap > MAX_OUTPUT {
        return INVALID;
    }
    if pc.checked_add(len as u64).is_none() ||
        (mode == Mode::X86 && pc + len as u64 > u64::from(u32::MAX) + 1) {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees input validity and nonoverlap; bounds checked above.
        let bytes = unsafe { slice::from_raw_parts(input, len) };
        let report = match encode(mode, pc, bytes) { Ok(r) => r, Err(e) => return e };
        if report.len() > cap { return SHORT; }
        // SAFETY: owned report is disjoint; destination capacity checked before writing.
        unsafe { ptr::copy_nonoverlapping(report.as_ptr(), out, report.len()); }
        report.len() as i32
    })).unwrap_or(PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(b: &[u8], mode: u32, pc: u64, out: &mut [u8]) -> i32 {
        // SAFETY: slices supply valid nonoverlapping buffers.
        unsafe { nd_x86_decode_page(b.as_ptr(), b.len(), mode, pc, out.as_mut_ptr(), out.len()) }
    }
    fn u32_at(b: &[u8], at: usize) -> u32 { u32::from_le_bytes(b[at..at+4].try_into().unwrap()) }
    fn validate(b: &[u8], mode: u32, pc: u64, expected_stop: u8, consumed: usize) -> Vec<u8> {
        let mut out = vec![0xa5; MAX_OUTPUT];
        let n = call(b, mode, pc, &mut out);
        assert!(n >= HEADER as i32);
        let n = n as usize;
        assert_eq!(&out[..8], &[b'N', b'D', b'I', b'X', 1, mode as u8, expected_stop, 0]);
        assert_eq!(u32_at(&out, 8) as usize, consumed);
        let mut at = HEADER;
        let mut position = 0;
        for _ in 0..u32_at(&out,12) {
            assert_eq!(u64::from_le_bytes(out[at..at+8].try_into().unwrap()), pc + position as u64);
            let size = out[at+8] as usize;
            assert!((1..=15).contains(&size));
            at += ROW_HEADER;
            assert_eq!(&out[at..at+size], &b[position..position+size]);
            at += size;
            position += size;
        }
        assert_eq!(position, consumed);
        assert_eq!(at, n);
        assert!(out[n..].iter().all(|v| *v == 0xa5));
        out.truncate(n);
        out
    }
    #[test] fn version_and_golden_page() {
        assert_eq!(nd_x86_abi_version(), 1);
        let b = validate(&[0x90,0x90],64,0x1000,0,2);
        assert_eq!(b, vec![78,68,73,88,1,64,0,0,2,0,0,0,2,0,0,0,
            0,16,0,0,0,0,0,0,1,144,1,16,0,0,0,0,0,0,1,144]);
    }
    #[test] fn unsupported_and_truncated_are_pages() {
        validate(&[0x90,0x66,0x66,0x90],64,0,1,1);
        validate(&[0x90,0x0f],64,0,2,1);
        validate(&[0x66,0x66],64,0,1,0);
        validate(&[0x0f],64,0,2,0);
    }
    #[test] fn x86_and_x64_modes() {
        validate(&[0x90],32,u32::MAX as u64,0,1);
        validate(&[0x90],64,u64::MAX-1,0,1);
        validate(&[0x62,0xf1,0x7c,0x4b,0x5a,0xca],64,0,0,6);
    }
    #[test] fn invalid_windows_do_not_write() {
        let mut out = [0xa5;64];
        assert_eq!(call(&[],64,0,&mut out), INVALID);
        assert_eq!(call(&[0x90],16,0,&mut out), INVALID);
        assert_eq!(call(&[0x90],64,u64::MAX,&mut out), INVALID);
        assert_eq!(call(&[0x90,0x90],32,u32::MAX as u64,&mut out), INVALID);
        assert_eq!(call(&vec![0x90;MAX_BYTES+1],64,0,&mut out), INVALID);
        assert_eq!(out,[0xa5;64]);
    }
    #[test] fn null_and_capacity_rejected() {
        let b = [0x90];
        let mut out = [0xa5;64];
        // SAFETY: all invalid pointer cases are rejected before dereference.
        unsafe {
            assert_eq!(nd_x86_decode_page(ptr::null(),1,64,0,out.as_mut_ptr(),out.len()),INVALID);
            assert_eq!(nd_x86_decode_page(b.as_ptr(),1,64,0,ptr::null_mut(),64),INVALID);
            assert_eq!(nd_x86_decode_page(b.as_ptr(),1,64,0,out.as_mut_ptr(),0),INVALID);
        }
        let mut oversized = vec![0xa5;MAX_OUTPUT+1];
        assert_eq!(call(&b,64,0,&mut oversized),INVALID);
        assert!(oversized.iter().all(|v| *v == 0xa5));
        assert_eq!(out,[0xa5;64]);
    }
    #[test] fn short_output_atomicity_and_exact_capacity() {
        let b = [0x90,0x90];
        let size = HEADER+20;
        for n in 1..size {
            let mut out=vec![0xa5;n];
            assert_eq!(call(&b,64,0,&mut out),SHORT);
            assert!(out.iter().all(|v| *v == 0xa5));
        }
        let mut out=vec![0xa5;size];
        assert_eq!(call(&b,64,0,&mut out),size as i32);
    }
    #[test] fn maximum_output_page() {
        let b=vec![0x90;MAX_BYTES];
        let out=validate(&b,64,0,0,MAX_BYTES);
        assert_eq!(out.len(),MAX_OUTPUT);
        assert_eq!(u32_at(&out,12),MAX_BYTES as u32);
    }
    #[test] fn concurrent_calls_are_independent() {
        let handles:Vec<_>=(0..16).map(|worker| std::thread::spawn(move || {
            for k in 0..32 {
                let pc=worker*4096+k*16;
                validate(&[0x90,0x90,0x0f],64,pc,2,2);
            }
        })).collect();
        for h in handles { h.join().unwrap(); }
    }
}
