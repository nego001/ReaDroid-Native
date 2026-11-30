# NDIM v1 — static instruction metadata (staged)

Separate from NDIX v1, which remains unchanged. Architecture-specific family IDs, not complete mnemonic or operand serialization. Each family is an explicit stable wire mapping, independent of Rust enum discriminants and Debug text. Append IDs only. Caller supplies authorized bytes and a known boundary. No execution or auto-mapping.

Header (16 bytes): magic NDIM (4); version 1 (u8); architecture (u8: 1 x86, 2 x64, 3 A32, 4 Thumb, 5 A64); stop (u8: 0 complete, 1 unsupported x86, 2 truncated x86); reserved zero (u8); consumed bytes (u32 LE); row count (u32 LE). Rows: address u64 LE, raw length u8, family u16 LE, raw bytes. 1–4096 input bytes; max 49168 output bytes. Unknown ARM family 0 is explicit and not a recognized instruction. ARM decoder errors remain errors. x86/x64 share a registry; other IDs are scoped by architecture. No JNI export or app UI yet.

## Frozen registry

### x86 / x64

| ID | Family |
|---:|---|
| 1 | Nop |
| 2 | Return |
| 3 | Breakpoint |
| 4 | Pause |
| 5 | CountBits |
| 6 | Sse |
| 7 | PackedInteger |
| 8 | HorizontalFloat |
| 9 | ExtendedPacked |
| 10 | RoundFloat |
| 11 | AvxFloat |
| 12 | AvxZero |
| 13 | EvexFloat |
| 14 | EvexBroadcast |
| 15 | EvexInteger |
| 16 | VectorMaskConvert |
| 17 | VectorMaskTest |
| 18 | MaskShift |
| 19 | MaskUnpack |
| 20 | MaskCompute |
| 21 | MaskTest |
| 22 | MaskTransfer |
| 23 | MaskWord |
| 24 | FusedFloat |
| 25 | BmiBinary |
| 26 | BmiUnary |
| 27 | RotateRightImmediate |
| 28 | MultiplyUnsignedDouble |
| 29 | AddCarryChain |
| 30 | CryptoXmm |
| 31 | VectorCrypto |
| 32 | Galois |
| 33 | DotProduct |
| 34 | Bf16 |
| 35 | PackedHalf |
| 36 | ControlledHalf |
| 37 | ConvertHalf |
| 38 | ScalarConvertHalf |
| 39 | HalfInteger |
| 40 | PackedHalfInteger |
| 41 | HalfCompare |
| 42 | HalfClass |
| 43 | HalfCompareFlags |
| 44 | HalfMath |
| 45 | BwAggregate |
| 46 | BwConvert |
| 47 | BwPack |
| 48 | BwShift |
| 49 | BwCompare |
| 50 | VectorCompact |
| 51 | DoubleWideShift |
| 52 | VectorBlockTransfer |
| 53 | VectorFpCompare |
| 54 | VectorFpClass |
| 55 | VectorFpCompareFlags |
| 56 | VectorReduction |
| 57 | VectorDecompose |
| 58 | VectorRoot |
| 59 | VexGather |
| 60 | VectorGatherScatter |
| 61 | ScalarIntFpConvert |
| 62 | VectorIntFpConvert |
| 63 | VectorFpConvert |
| 64 | VectorFpPermute |
| 65 | VectorFpShuffle |
| 66 | VectorMove |
| 67 | ScalarFpArithmetic |
| 68 | VectorArithmetic |
| 69 | VectorLogical |
| 70 | VexVectorBlend |
| 71 | VectorBlend |
| 72 | VexVectorBroadcast |
| 73 | VectorBroadcast |
| 74 | VectorFloatBlockTransfer |
| 75 | WideOrganize |
| 76 | WideShift |
| 77 | WideAbsolute |
| 78 | VectorRotate |
| 79 | WideCompare |
| 80 | WideArithmetic |
| 81 | VectorIntersection |
| 82 | VectorConflict |
| 83 | VectorTernaryLogic |
| 84 | VectorBitShuffleMask |
| 85 | VectorPopulation |
| 86 | DoubleWordShift |
| 87 | ByteOrganize |
| 88 | ByteBroadcastGpr |
| 89 | WordOrganize |
| 90 | WordBroadcastGpr |
| 91 | LegacyHalfConvert |
| 92 | MoveHalf |
| 93 | MoveHalfWord |
| 94 | ComplexHalf |
| 95 | FusedHalf |
| 96 | EvexExtension |
| 97 | AvxInteger |
| 98 | ScalarConvert |
| 99 | String |
| 100 | Shift |
| 101 | DoubleShift |
| 102 | Bit |
| 103 | BitScan |
| 104 | Exchange |
| 105 | CompareExchangePair |
| 106 | Fence |
| 107 | BinaryImmediate |
| 108 | Unary |
| 109 | Binary |
| 110 | Lea |
| 111 | ExtendMove |
| 112 | Multiply |
| 113 | MultiplyImmediate |
| 114 | ConditionalMove |
| 115 | SetCondition |
| 116 | PushPop |
| 117 | IncDec |
| 118 | MoveImmediate |
| 119 | Branch |

### A32

| ID | Family |
|---:|---|
| 0 | Unknown |
| 1 | Nop |
| 2 | DataRegisterShift |
| 3 | LongMultiply |
| 4 | ExtraMemory |
| 5 | DataRegister |
| 6 | Multiply |
| 7 | MemoryRegister |
| 8 | MemoryWriteback |
| 9 | BlockTransfer |
| 10 | Branch |
| 11 | Exchange |
| 12 | DataImmediate |
| 13 | MemoryImmediate |

### Thumb

| ID | Family |
|---:|---|
| 0 | Unknown |
| 1 | Nop |
| 2 | It |
| 3 | WideMove |
| 4 | WideAddSub |
| 5 | ShiftImmediate |
| 6 | AddSub |
| 7 | Alu |
| 8 | HighRegister |
| 9 | MemoryRegister |
| 10 | MemoryImmediate |
| 11 | StackList |
| 12 | BlockTransfer |
| 13 | Branch |
| 14 | Exchange |
| 15 | Immediate |
| 16 | LiteralLoad |
| 17 | MemoryWord |

### A64

| ID | Family |
|---:|---|
| 0 | Unknown |
| 1 | Nop |
| 2 | FpBinary |
| 3 | FpUnary |
| 4 | VectorArithmetic |
| 5 | VectorLogical |
| 6 | LogicalImmediate |
| 7 | Bitfield |
| 8 | Extract |
| 9 | AddSubRegister |
| 10 | LogicalRegister |
| 11 | MultiplyAdd |
| 12 | Divide |
| 13 | VariableShift |
| 14 | PcAddress |
| 15 | LiteralLoad |
| 16 | MemoryImmediate |
| 17 | MemoryPair |
| 18 | Branch |
| 19 | Conditional |
| 20 | CompareBranch |
| 21 | TestBranch |
| 22 | RegisterBranch |
| 23 | Return |
| 24 | WideMove |
| 25 | AddSubImmediate |

Ten tests staged: golden bytes, modes, partial pages, unknown ARM, Thumb width, typed errors, limits, registry, modern x86, determinism. No local Rust compilation or workflow for this commit.
