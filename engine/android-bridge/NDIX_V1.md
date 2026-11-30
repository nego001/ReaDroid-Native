# NDIX v1 — staged native instruction page ABI

Internal Rust/C contract only. This is not an exported Android JNI method, a UI feature, a full disassembly representation, or permission to execute input. Existing hexadecimal ABI and symbol allowlist are unchanged. No new dependency.

## Calls

```c
int32_t nd_x86_abi_version(void);
int32_t nd_x86_decode_page(const uint8_t *input, size_t len,
    uint32_t mode_bits, uint64_t pc, uint8_t *out, size_t cap);
```

Inputs: 1–4096 bytes, explicit x86 (32) or x64 (64) mode, logical PC, non-overlapping caller-owned stable input/output buffers. Output capacity 1–40976 bytes. PC is not a pointer. Reject invalid windows and address overflow. Positive return = byte length (no NUL); -1 invalid, -2 short, -3 caught unwind. Caller must satisfy pointer validity contract; this ABI cannot validate arbitrary foreign pointers. Failures leave output unchanged. Partial decoding returns a positive page with a nonzero stop.

## Binary layout (little-endian)

| Offset | Size | Meaning |
|---|---:|---|
| 0 | 4 | ASCII NDIX |
| 4 | 1 | Version 1 |
| 5 | 1 | Mode 32 or 64 |
| 6 | 1 | Stop: 0 complete, 1 unsupported, 2 truncated |
| 7 | 1 | Reserved zero |
| 8 | 4 | Consumed bytes; also stop offset |
| 12 | 4 | Instruction count |
| 16 | variable | Repeated rows: u64 address, u8 length (1–15), raw instruction bytes |

All rows are contiguous and reconstruct the verified prefix exactly. Never resynchronize on invalid bytes. Worst case 4096 one-byte instructions: 16 + 4096 × 10 = 40976 bytes. No operation names or operand serialization yet; a later schema must define stable IDs rather than using Rust Debug text.

Eight bridge unit contracts added: version/golden bytes, partial pages, mode/address boundaries, invalid windows, null/capacity bounds, short output atomicity, maximum output and 512 independent concurrent calls. Rust tests not yet executed; staged pending existing layer 82 integration. No Java/Android packaging or export-list change, no new CI.
