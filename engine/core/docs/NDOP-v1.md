# NDOP v1 — operand projection transport

Read-only logical coordinates. This stream represents the existing operand projection, not full assembly, evaluated operands, or executable instructions. It is independent of NDIM v1 and does not replace the metadata protocol.

All multi-byte integers are little endian. Signed displacements use two's complement. Booleans are 0 or 1. A consumer must reject unknown versions, tags, incorrect payload lengths, invalid values, nonzero reserved fields and trailing bytes. A consumer must also cross-check the caller's architecture, input length, start address and contiguous row boundaries, and, when combined with NDIM, match its row coordinates and stop state. No parser or JNI entry point is supplied by this layer.

## Framing

Header (16 bytes): ASCII NDOP, version u8 (=1), architecture u8 (1 x86, 2 x64, 3 A32, 4 Thumb, 5 A64), stop u8 (0 complete, 1 unsupported, 2 truncated), reserved zero u8, consumed u32, row count u32.

Row (14 bytes): address u64, offset u16, length u8, state u8 (0 explicit, 1 unknown, 2 not projected), operand count u8, reserved zero u8. States 1 and 2 require count 0. State 0 may also have count 0. No guessed rows after a partial stop. Each operand has tag u8, payload length u8 and payload.

Limits: input 1..4096 bytes, output <= 1 MiB, <=8 operands per row; no allocation from untrusted output lengths in this encoder.

## Payload registry

| Tag | Length | Payload, in order |
| --- | ---: | --- |
| 1 | 3 | x86 index, bits, high-byte bool |
| 2 | 1 | ARM32 index |
| 3 | 3 | ARM64 register |
| 4 | 18 | value u64, raw u64, encoded bits, shift |
| 5 | 24 | x86 address, address bits, operand bits, segment |
| 6 | 9 | target |
| 7 | 3 | ARM32 register, shift |
| 8 | 3 | ARM32 register, shift kind, amount register |
| 9 | 8 | ARM32 base, bits, index mode, offset kind, offset payload |
| 10 | 10 | ARM64 base register, displacement i32, bits, scaled bool, pair bool |
| 11 | 2 | register list mask u16 |
| 12 | 5 | ARM64 register, shift kind, amount |
| 13 | 3 | Thumb register, shift kind, amount |
| 14 | 10 | target, bits |
| 15 | 5 | vector index, bits u16, mask |
| 16 | 28 | x86 address, address bits, bits u16, segment, mask, broadcast bool |
| 17 | 2 | ARM64 FP index, bits |
| 18 | 3 | ARM64 vector index, bits, element bits |
| 19 | 1 | vector FP control |

Unmarked fields are u8. ARM64 register: class (0 general, 1 SP, 2 zero), wide bool, index (31 for SP/zero). Target: state (0 address, 1 overflow), u64 (zero for overflow). Mask: kind (0 none, 1 merge, 2 zero), index (0 for none). Segment: 0 none, 1 ES, 2 CS, 3 SS, 4 DS, 5 FS, 6 GS.

x86 address (21 bytes): base kind (0 none, 1 register, 2 RIP, 3 EIP), base index (zero except register), index register (255 absent), scale, displacement i64, relative target state (0 none, 1 address, 2 overflow), relative target u64 (zero unless state 1).

Shift kind: 0 LSL, 1 LSR, 2 ASR, 3 ROR. ARM32 immediate shift additionally permits 4 RRX with amount zero. Thumb shift permits 0..2. Index mode: 0 offset, 1 pre-writeback, 2 post-writeback. ARM32 offset kind 0 is signed i32 displacement; kind 1 is offset register, add bool, shift kind, shift amount.

FP control: 0 default, 1 SAE, 2 nearest SAE, 3 down SAE, 4 up SAE, 5 zero SAE. Explicit fixed zero immediate (Thumb RSB) has encoded bits 0. Projection remains partial; operand framing is not evidence of full instruction semantics.
