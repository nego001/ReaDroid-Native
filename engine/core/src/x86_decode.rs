//! Deliberately limited x86 legacy/long-mode decoder. An unsupported opcode
//! or prefix stops the window at its starting byte; no guessed length or
//! resynchronization. Static metadata only, not execution or full ISA proof.
use crate::ReadSession;
use std::io::{self,Read,Seek};
pub const MAX_BYTES:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Mode{X86,X64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Segment{Es,Cs,Ss,Ds,Fs,Gs}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StringKind{Movs,Cmps,Stos,Lods,Scas}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Repeat{None,Rep,Repe,Repne}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ShiftKind{Rol,Ror,Rcl,Rcr,Shl,Shr,Sar}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ShiftCount{One,Cl,Immediate(u8)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BitKind{Test,Set,Reset,Complement}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BitIndex{Register(u8),Immediate(u8)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ExchangeKind{Xchg,Xadd,Cmpxchg}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum FenceKind{Load,Store,Full}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum LockKind{None,Explicit,Implicit}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CountKind{Population,LeadingZeros,TrailingZeros}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CpuFeature{Popcnt,Lzcnt,Bmi1,Sse,Sse2,Sse3,Ssse3,Sse41,Sse42,Avx,Avx2,Avx512F,Avx512Bw,Avx512Dq,Avx512Vl,Fma,Bmi2,Adx,Aes,Pclmulqdq,Sha,Vaes,Vpclmulqdq,Gfni,AvxVnni,Avx512Vnni,Avx512Bf16,Avx512Fp16,F16c,Avx512Vbmi,Avx512Vbmi2,Avx512BitAlg,Avx512Vpopcntdq,Avx512Cd,Avx512Vp2intersect}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WithoutFeature{InvalidOpcode,BitScan{reverse:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct FeatureRequirement{pub feature:CpuFeature,pub without:WithoutFeature}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Target{Address(u64),Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Base{None,Register(u8),Rip,Eip}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Memory{pub base:Base,pub index:Option<u8>,pub scale:u8,pub displacement:i64,pub rip_target:Option<Target>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct VsibMemory{pub base:Base,pub vector_index:u8,pub index_bits:u8,pub index_width:VectorWidth,pub scale:u8,pub displacement:i64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Operand{Register(u8),HighByte(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum XmmOperand{Register(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum FloatFormat{PackedSingle,PackedDouble,ScalarSingle,ScalarDouble}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SseKind{MoveUnaligned,MoveAligned,Add,Sub,Mul,Div,Min,Max,Sqrt,And,AndNot,Or,Xor}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum PackedKind{MoveAligned,MoveUnaligned,Add,Sub,Equal,GreaterSigned,And,AndNot,Or,Xor}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ConversionKind{IntToFloat,FloatToIntRounded,FloatToIntTruncated}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ConversionOperand{Xmm(u8),Gpr(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HorizontalKind{Add,Sub,AddSub}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ExtendedPackedKind{ShuffleBytes,Abs,HorizontalAdd,HorizontalSub,MultiplyLow,Equal,GreaterSigned,Test}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum RoundFormat{PackedSingle,PackedDouble,ScalarSingle,ScalarDouble}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorWidth{Bits128,Bits256,Bits512}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HalfControl{Default,Sae,NearestSae,DownSae,UpSae,ZeroSae}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorFpControl{Default,Sae,NearestSae,DownSae,UpSae,ZeroSae}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorRootKind{SquareRoot,Reciprocal14,ReciprocalRoot14}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorFpShuffleKind{Shuffle,UnpackLow,UnpackHigh,DuplicateLow,DuplicateHigh,DuplicateDouble}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorFpPermuteKind{WithinLaneImmediate,WithinLaneVariable,AcrossLanesVariable,AcrossLanesImmediate,IndexDestination,TableDestination,ShuffleBlocks128}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorDecomposeKind{GetExponent,GetMantissa,Scale}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorReductionKind{Reduce,RoundScale,Fixup}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorArithmeticKind{Integer(PackedKind),Float(SseKind)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HalfConvertKind{HalfToSingle,SingleToHalf,HalfToDouble,DoubleToHalf}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HalfIntegerKind{IntegerToHalf,HalfToInteger,HalfToIntegerTruncate}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HalfMathKind{GetExponent,GetMantissa,Reciprocal,ReciprocalSqrt,Scale,Reduce,RoundScale}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorOperand{Register(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BroadcastSource{Vector(u8),Gpr(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VectorZero{Upper,All}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WriteMask{None,Merge(u8),Zero(u8)}
/// Blend selects source2 for set bits; clear bits select source1 or zero.
/// No control mask selects source2 throughout, not the old destination.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BlendControl{AllSecond,Select{register:u8,zero_unselected:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum VexBlendControl{Immediate{raw:u8},VectorMask{register:u8,raw:u8}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MaskLogic{And,Or,Xor,Not}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MaskOperation{And,AndNot,Or,Xor,Xnor,Not,Add}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MaskOperand{K(u8),Gpr(u8),Memory(Memory)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum FmaOrder{Order132,Order213,Order231}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum FmaKind{Add,Sub,NegAdd,NegSub,AddSub,SubAdd}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BmiKind{AndNot,Extract,ZeroHigh,Deposit,ExtractParallel,ShiftLeft,ShiftRight,ShiftArithmetic}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BmiUnaryKind{ResetLowest,MaskLowest,IsolateLowest}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CarryChain{Carry,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GaloisKind{MultiplyBytes,Affine,AffineInverse}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GaloisEncoding{Legacy,Vex,Evex}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum DotProductKind{UnsignedSignedBytes,SignedWords}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Bf16Kind{ConvertSingle,ConvertPair,DotProduct}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CryptoKind{AesInverseMix,AesEncrypt,AesEncryptLast,AesDecrypt,AesDecryptLast,AesKeygen,CarrylessMultiply,Sha1NextE,Sha1Message1,Sha1Message2,Sha1Rounds4,Sha256Rounds2,Sha256Message1,Sha256Message2}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum EvexExtensionKind{Integer(PackedKind),Float(SseKind),BwArithmetic(BwArithmeticKind)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwArithmeticKind{SaturatingAdd{signed:bool},SaturatingSub{signed:bool},MultiplyLow,MultiplyHigh{signed:bool},Extremum{maximum:bool,signed:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WideArithmeticKind{MultiplyLow,MultiplyEvenDwords{signed:bool},Extremum{maximum:bool,signed:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwCompareKind{Predicate{signed:bool,predicate:u8},Equal,GreaterSigned}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwShiftKind{Left,RightLogical,RightArithmetic,ByteLeft,ByteRight,AlignRight}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwShiftCount{Immediate(u8),Uniform,PerLane}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwPackKind{PackSaturating{signed_output:bool},Unpack{high:bool}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwConvertKind{WidenSigned,WidenUnsigned,NarrowTruncate,NarrowSignedSaturating,NarrowUnsignedSaturating}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BwAggregateKind{AbsoluteSigned,AverageUnsignedRounded,MultiplyAddSigned,MultiplyAddUnsignedSignedSaturating,MultiplyHighRoundedSigned,SumAbsoluteDifferencesUnsigned}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WordOrganizeKind{Permute,PermuteIndexDestination,PermuteTableDestination,Broadcast,ShuffleHigh,ShuffleLow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum WideOrganizeKind{Permute,PermuteImmediate,PermuteIndexDestination,PermuteTableDestination,ShuffleDwords,ShuffleBlocks128,Align}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ByteOrganizeKind{ShuffleLane,Permute,PermuteIndexDestination,PermuteTableDestination,Broadcast,MultiShift}
/// AVX512F is required by this selected subset; extension specifies any
/// additional family (or F alone), and vl indicates an additional VL requirement.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Avx512Requirements{pub extension:CpuFeature,pub vl:bool}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum AvxIntegerKind{Packed(PackedKind),Extended(ExtendedPackedKind),PermuteDwords,BlendDwords}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BinaryKind{Mov,Add,Or,Adc,Sbb,And,Sub,Xor,Cmp,Test}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum UnaryKind{Inc,Dec,Call,Jump,Push,Not,Neg,Mul,Imul,Div,Idiv}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Immediate{pub encoded_bits:u8,pub raw:u64,pub value:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Op{
    Nop,Return,Breakpoint,Pause,
    CountBits{kind:CountKind,width:u8,destination:u8,source:Operand},
    Sse{kind:SseKind,format:FloatFormat,destination:XmmOperand,source:XmmOperand},
    PackedInteger{kind:PackedKind,lane_bits:Option<u8>,destination:XmmOperand,source:XmmOperand},
    HorizontalFloat{kind:HorizontalKind,format:FloatFormat,destination:XmmOperand,source:XmmOperand},
    ExtendedPacked{kind:ExtendedPackedKind,lane_bits:Option<u8>,destination:XmmOperand,source:XmmOperand,feature:CpuFeature},
    RoundFloat{format:RoundFormat,destination:XmmOperand,source:XmmOperand,control:u8},
    AvxFloat{kind:SseKind,format:FloatFormat,width:VectorWidth,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand},
    AvxZero{kind:VectorZero},
    EvexFloat{kind:SseKind,format:FloatFormat,width:VectorWidth,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,mask:WriteMask},
    EvexBroadcast{kind:SseKind,format:FloatFormat,destination:u8,source1:u8,memory:Memory,mask:WriteMask},
    EvexInteger{kind:PackedKind,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    VectorMaskConvert{to_mask:bool,width:VectorWidth,lane_bits:u8,vector:u8,k:u8,feature:CpuFeature},
    VectorMaskTest{negated:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,feature:CpuFeature},
    MaskShift{left:bool,bits:u8,destination:u8,source:u8,count:u8,feature:CpuFeature},
    MaskUnpack{input_bits:u8,output_bits:u8,destination:u8,source1:u8,source2:u8,feature:CpuFeature},
    MaskCompute{kind:MaskOperation,bits:u8,destination:u8,source1:Option<u8>,source2:u8,feature:CpuFeature},
    MaskTest{or:bool,bits:u8,source1:u8,source2:u8,feature:CpuFeature},
    MaskTransfer{bits:u8,destination:MaskOperand,source:MaskOperand,feature:CpuFeature},
    MaskWord{kind:MaskLogic,destination:u8,source1:Option<u8>,source2:u8},
    FusedFloat{kind:FmaKind,order:FmaOrder,format:FloatFormat,width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand},
    // Encoded operands in assembly order, independent of execution.
    BmiBinary{kind:BmiKind,width:u8,destination:u8,source1:Operand,source2:Operand},
    BmiUnary{kind:BmiUnaryKind,width:u8,destination:u8,source:Operand},
    RotateRightImmediate{width:u8,destination:u8,source:Operand,count:u8},
    // MULX has an implicit EDX/RDX input and two explicit destinations.
    MultiplyUnsignedDouble{width:u8,high_destination:u8,low_destination:u8,source:Operand,implicit_source:u8},
    // ADCX reads/writes CF; ADOX reads/writes OF. Other flags are preserved.
    AddCarryChain{chain:CarryChain,width:u8,destination:u8,source:Operand},
    CryptoXmm{kind:CryptoKind,destination:u8,source:XmmOperand,control:Option<u8>,implicit_xmm0:bool},
    VectorCrypto{kind:CryptoKind,width:VectorWidth,evex:bool,destination:u8,source1:u8,source2:VectorOperand,control:Option<u8>},
    Galois{kind:GaloisKind,encoding:GaloisEncoding,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,control:Option<u8>,mask:WriteMask,broadcast:bool},
    // Destination is an accumulator input and output; results are dwords.
    DotProduct{kind:DotProductKind,saturating:bool,width:VectorWidth,evex:bool,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    // width is the encoded input vector width; single-source conversion narrows.
    Bf16{kind:Bf16Kind,width:VectorWidth,destination_width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    PackedHalf{kind:SseKind,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    // Scalar high bits come from source1, even for square root.
    // Controlled packed forms are always 512-bit; LL encodes RC, not width.
    ControlledHalf{kind:SseKind,scalar:bool,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,control:HalfControl},
    // width denotes the FP32/FP64 side; memory tuple and register widths differ.
    ConvertHalf{kind:HalfConvertKind,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:HalfControl},
    ScalarConvertHalf{kind:HalfConvertKind,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,control:HalfControl},
    // GPR operands have 16 registers; XMM operands have 32. Width is
    // the integer width, not the size of the FP16 memory operand.
    HalfInteger{kind:HalfIntegerKind,signed:bool,width:u8,destination:ConversionOperand,source1:Option<u8>,source2:ConversionOperand,control:HalfControl},
    // Width is the integer vector side; the FP16 side may be narrower.
    PackedHalfInteger{kind:HalfIntegerKind,signed:bool,lane_bits:u8,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:HalfControl},
    // Mask destinations are K0-K7, never vector registers. Predicate and
    // class immediates describe the encoded operation, not evaluated values.
    HalfCompare{scalar:bool,width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand,predicate:u8,mask:WriteMask,broadcast:bool,control:HalfControl},
    HalfClass{scalar:bool,width:VectorWidth,destination:u8,source2:VectorOperand,classes:u8,mask:WriteMask,broadcast:bool},
    // COMI/UCOMI write status flags, not a vector or mask destination.
    HalfCompareFlags{unordered:bool,source1:u8,source2:VectorOperand,control:HalfControl},
    // Encoded mathematical operation only; no evaluation of FP values.
    HalfMath{kind:HalfMathKind,scalar:bool,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool,control:HalfControl},
    // Each complex element is a pair of FP16 components (32 bits).
    // VMOVSH normalizes both register encodings into assembly operand order.
    // Original F16C / AVX512F conversion pair, distinct from FP16 X forms.
    // Immediate forms use vvvv as destination, ModRM.reg as opcode extension.
    // Other forms use ModRM.reg as destination and vvvv as first source.
    // Pack input is signed; output signedness is explicit. Unpack interleaves
    // elements without conversion. Both operate independently per 128-bit lane.
    BwAggregate{kind:BwAggregateKind,width:VectorWidth,input_bits:u8,output_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask},
    BwConvert{kind:BwConvertKind,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:VectorOperand,source:VectorOperand,mask:WriteMask},
    BwPack{kind:BwPackKind,width:VectorWidth,input_bits:u8,output_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    BwShift{kind:BwShiftKind,count:BwShiftCount,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask},
    BwCompare{kind:BwCompareKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask},
    VectorCompact{compress:bool,width:VectorWidth,lane_bits:u8,destination:VectorOperand,source:VectorOperand,mask:WriteMask},
    DoubleWideShift{left:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool},
    VectorBlockTransfer{extract:bool,width:VectorWidth,block_width:VectorWidth,lane_bits:u8,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,immediate:u8,mask:WriteMask,feature:CpuFeature},
    VectorFpCompare{scalar:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,predicate:u8,mask:WriteMask,broadcast:bool,control:VectorFpControl},
    VectorFpClass{scalar:bool,width:VectorWidth,lane_bits:u8,destination:u8,source2:VectorOperand,classes:u8,mask:WriteMask,broadcast:bool},
    // COMI/UCOMI produce ZF/PF/CF and clear OF/SF/AF; no vector destination.
    VectorFpCompareFlags{unordered:bool,lane_bits:u8,source1:u8,source2:VectorOperand,control:VectorFpControl},
    VectorReduction{kind:VectorReductionKind,scalar:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,reads_destination:bool,immediate:u8,mask:WriteMask,broadcast:bool,control:VectorFpControl,feature:CpuFeature},
    VectorDecompose{kind:VectorDecomposeKind,scalar:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool,control:VectorFpControl},
    VectorRoot{kind:VectorRootKind,scalar:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:VectorFpControl},
    // Scalar result in low lane; upper 128-bit lanes come from source1.
    // WithinLaneVariable uses source1 as data; AcrossLanesVariable uses it as indices.
    // IndexDestination reads old destination indices; TableDestination reads old destination table.
    // Width denotes the larger packed operand; scalar forms use XMM on both sides.
    // Packed signed/unsigned DQ/QQ and FP32/64 conversions, with explicit mixed widths.
    // Mask is a read/write progress mask; scatter has a memory destination.
    VexGather{floating:bool,width:VectorWidth,data_width:VectorWidth,data_bits:u8,lanes:u8,destination:u8,memory:VsibMemory,mask_vector:u8},
    VectorGatherScatter{scatter:bool,floating:bool,width:VectorWidth,data_width:VectorWidth,data_bits:u8,lanes:u8,vector:u8,memory:VsibMemory,mask_register:u8},
    ScalarIntFpConvert{kind:ConversionKind,signed:bool,float_bits:u8,int_bits:u8,destination:ConversionOperand,source1:Option<u8>,source2:ConversionOperand,control:VectorFpControl},
    VectorIntFpConvert{to_float:bool,signed:bool,truncated:bool,source_bits:u8,destination_bits:u8,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:VectorFpControl,feature:CpuFeature},
    VectorFpConvert{widening:bool,scalar:bool,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:VectorFpControl},
    VectorFpPermute{kind:VectorFpPermuteKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool},
    VectorFpShuffle{kind:VectorFpShuffleKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool},
    VectorMove{floating:bool,scalar:bool,aligned:bool,width:VectorWidth,lane_bits:u8,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,feature:CpuFeature},
    ScalarFpArithmetic{kind:SseKind,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,control:VectorFpControl},
    VectorArithmetic{kind:VectorArithmeticKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:VectorFpControl},
    VectorLogical{kind:PackedKind,floating:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,feature:CpuFeature},
    VexVectorBlend{floating:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,control:VexBlendControl,feature:CpuFeature},
    VectorBlend{floating:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,control:BlendControl,broadcast:bool,feature:CpuFeature},
    VexVectorBroadcast{floating:bool,width:VectorWidth,lane_bits:Option<u8>,block_bits:u16,destination:u8,source:VectorOperand,feature:CpuFeature},
    VectorBroadcast{floating:bool,width:VectorWidth,lane_bits:u8,block_bits:u16,destination:u8,source:BroadcastSource,mask:WriteMask,feature:CpuFeature},
    VectorFloatBlockTransfer{extract:bool,width:VectorWidth,block_width:VectorWidth,lane_bits:u8,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,immediate:u8,mask:WriteMask,feature:CpuFeature},
    WideOrganize{kind:WideOrganizeKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool},
    WideShift{kind:BwShiftKind,count:BwShiftCount,width:VectorWidth,lane_bits:u8,source2_width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    WideAbsolute{width:VectorWidth,lane_bits:u8,destination:u8,source:VectorOperand,mask:WriteMask,broadcast:bool},
    VectorRotate{left:bool,width:VectorWidth,lane_bits:u8,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask,broadcast:bool},
    WideCompare{kind:BwCompareKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool},
    WideArithmetic{kind:WideArithmeticKind,width:VectorWidth,input_bits:u8,output_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,feature:CpuFeature},
    VectorIntersection{width:VectorWidth,lane_bits:u8,encoded_destination:u8,destination_pair:[u8;2],source1:u8,source2:VectorOperand,broadcast:bool},
    VectorConflict{leading_zeros:bool,width:VectorWidth,lane_bits:u8,destination:u8,source:VectorOperand,mask:WriteMask,broadcast:bool},
    VectorTernaryLogic{width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,control:u8,mask:WriteMask,broadcast:bool},
    VectorBitShuffleMask{width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask},
    VectorPopulation{width:VectorWidth,lane_bits:u8,destination:u8,source:VectorOperand,mask:WriteMask,broadcast:bool,feature:CpuFeature},
    DoubleWordShift{left:bool,width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask},
    ByteOrganize{kind:ByteOrganizeKind,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,mask:WriteMask,broadcast:bool,feature:CpuFeature},
    ByteBroadcastGpr{width:VectorWidth,destination:u8,source:u8,mask:WriteMask},
    WordOrganize{kind:WordOrganizeKind,width:VectorWidth,destination:u8,source1:Option<u8>,source2:VectorOperand,immediate:Option<u8>,mask:WriteMask},
    WordBroadcastGpr{width:VectorWidth,destination:u8,source:u8,mask:WriteMask},
    LegacyHalfConvert{to_half:bool,evex:bool,width:VectorWidth,destination_width:VectorWidth,source_width:VectorWidth,destination:VectorOperand,source:VectorOperand,immediate:Option<u8>,mask:WriteMask,control:HalfControl},
    MoveHalf{destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,mask:WriteMask},
    // VMOVW uses 32-bit GPR names with a 16-bit transferred word.
    MoveHalfWord{destination:ConversionOperand,source:ConversionOperand},
    ComplexHalf{accumulate:bool,conjugate:bool,scalar:bool,width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:HalfControl},
    FusedHalf{kind:FmaKind,order:FmaOrder,scalar:bool,width:VectorWidth,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,broadcast:bool,control:HalfControl},
    EvexExtension{kind:EvexExtensionKind,width:VectorWidth,lane_bits:u8,destination:u8,source1:u8,source2:VectorOperand,mask:WriteMask,feature:CpuFeature},
    AvxInteger{kind:AvxIntegerKind,width:VectorWidth,lane_bits:Option<u8>,destination:VectorOperand,source1:Option<u8>,source2:VectorOperand,control:Option<u8>,feature:CpuFeature},
    ScalarConvert{kind:ConversionKind,float_bits:u8,int_bits:u8,destination:ConversionOperand,source:ConversionOperand},
    String{kind:StringKind,width:u8,repeat:Repeat},
    Shift{kind:ShiftKind,width:u8,operand:Operand,count:ShiftCount},
    DoubleShift{right:bool,width:u8,destination:Operand,source:u8,count:ShiftCount},
    Bit{kind:BitKind,width:u8,operand:Operand,index:BitIndex},
    BitScan{reverse:bool,width:u8,destination:u8,source:Operand},
    Exchange{kind:ExchangeKind,width:u8,destination:Operand,source:Operand},
    CompareExchangePair{width:u8,memory:Memory},
    Fence{kind:FenceKind},
    BinaryImmediate{kind:BinaryKind,width:u8,operand:Operand,immediate:Immediate},
    Unary{kind:UnaryKind,width:u8,operand:Operand},
    Binary{kind:BinaryKind,width:u8,destination:Operand,source:Operand},
    Lea{width:u8,destination:u8,memory:Memory},
    ExtendMove{signed:bool,destination_width:u8,source_width:u8,destination:u8,source:Operand},
    Multiply{width:u8,destination:u8,source:Operand},
    MultiplyImmediate{width:u8,destination:u8,source:Operand,immediate:Immediate},
    ConditionalMove{condition:u8,width:u8,destination:u8,source:Operand},
    SetCondition{condition:u8,destination:Operand},
    PushPop{pop:bool,register:u8,width:u8},
    IncDec{decrement:bool,register:u8},
    MoveImmediate{register:u8,width:u8,value:u64},
    Branch{call:bool,condition:Option<u8>,target:Target},
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Instruction{pub address:u64,pub bytes:Vec<u8>,pub op:Op,pub address_width:u8,pub segment_override:Option<Segment>,pub locked:bool}
impl Instruction{
    /// AVX encoding requirement; OSXSAVE/XCR0 and target CPU state are not evaluated.
    pub fn avx512_requirements(&self)->Option<Avx512Requirements>{
        match self.op{
            Op::VectorFpCompare{scalar,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::VectorFpClass{scalar,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Dq,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::VectorFpCompareFlags{..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:false}),
            Op::VectorReduction{scalar,width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::VectorDecompose{scalar,width,..}|Op::VectorRoot{scalar,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::VectorGatherScatter{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::ScalarIntFpConvert{..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:false}),
            Op::VectorIntFpConvert{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::VectorFpConvert{scalar,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::VectorFpPermute{width,..}|Op::VectorFpShuffle{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::VectorMove{scalar,width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::ScalarFpArithmetic{..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:false}),
            Op::VectorArithmetic{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::VectorLogical{width,feature,..}|Op::VectorBlend{width,feature,..}|Op::VectorBroadcast{width,feature,..}|Op::VectorFloatBlockTransfer{width,feature,..}|Op::VectorBlockTransfer{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::WideOrganize{width,..}|Op::WideShift{width,..}|Op::WideAbsolute{width,..}|Op::VectorRotate{width,..}|Op::WideCompare{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::WideArithmetic{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::VectorIntersection{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Vp2intersect,vl:width!=VectorWidth::Bits512}),
            Op::VectorConflict{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Cd,vl:width!=VectorWidth::Bits512}),
            Op::VectorTernaryLogic{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::VectorBitShuffleMask{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512BitAlg,vl:width!=VectorWidth::Bits512}),
            Op::VectorPopulation{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::DoubleWideShift{width,..}|Op::VectorCompact{width,..}|Op::DoubleWordShift{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Vbmi2,vl:width!=VectorWidth::Bits512}),
            Op::ByteOrganize{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::ByteBroadcastGpr{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Bw,vl:width!=VectorWidth::Bits512}),
            Op::VectorMaskConvert{width,feature,..}|Op::VectorMaskTest{width,feature,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::MaskShift{feature,..}|Op::MaskUnpack{feature,..}|Op::MaskCompute{feature,..}|Op::MaskTest{feature,..}|Op::MaskTransfer{feature,..}=>Some(Avx512Requirements{extension:feature,vl:false}),
            Op::BwAggregate{width,..}|Op::BwConvert{width,..}|Op::BwPack{width,..}|Op::BwShift{width,..}|Op::BwCompare{width,..}|Op::WordOrganize{width,..}|Op::WordBroadcastGpr{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Bw,vl:width!=VectorWidth::Bits512}),
            Op::LegacyHalfConvert{evex:true,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:width!=VectorWidth::Bits512}),
            Op::MoveHalf{..}|Op::MoveHalfWord{..}|Op::HalfCompareFlags{..}|Op::HalfInteger{..}|Op::ScalarConvertHalf{..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:false}),
            Op::PackedHalfInteger{width,..}|Op::ConvertHalf{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:width!=VectorWidth::Bits512}),
            Op::ComplexHalf{scalar,width,..}|Op::HalfMath{scalar,width,..}|Op::HalfCompare{scalar,width,..}|Op::HalfClass{scalar,width,..}|Op::FusedHalf{scalar,width,..}|Op::ControlledHalf{scalar,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:!scalar&&width!=VectorWidth::Bits512}),
            Op::PackedHalf{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Fp16,vl:width!=VectorWidth::Bits512}),
            Op::Bf16{width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Bf16,vl:width!=VectorWidth::Bits512}),
            Op::DotProduct{evex:true,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512Vnni,vl:width!=VectorWidth::Bits512}),
            Op::Galois{encoding:GaloisEncoding::Evex,width,..}=>Some(Avx512Requirements{extension:CpuFeature::Gfni,vl:width!=VectorWidth::Bits512}),
            Op::EvexExtension{feature,width,..}=>Some(Avx512Requirements{extension:feature,vl:width!=VectorWidth::Bits512}),
            Op::VectorCrypto{kind,width,evex:true,..}=>Some(Avx512Requirements{extension:if kind==CryptoKind::CarrylessMultiply{CpuFeature::Vpclmulqdq}else{CpuFeature::Vaes},vl:width!=VectorWidth::Bits512}),
            Op::EvexFloat{..}|Op::EvexBroadcast{..}|Op::EvexInteger{..}|Op::MaskWord{..}=>Some(Avx512Requirements{extension:CpuFeature::Avx512F,vl:false}),
            _=>None
        }
    }
    /// BMI uses VEX encoding, but does not require AVX vector state.
    pub fn bmi_feature(&self)->Option<CpuFeature>{
        match self.op{
            Op::BmiBinary{kind:BmiKind::AndNot|BmiKind::Extract,..}|Op::BmiUnary{..}=>Some(CpuFeature::Bmi1),
            Op::BmiBinary{..}|Op::RotateRightImmediate{..}|Op::MultiplyUnsignedDouble{..}=>Some(CpuFeature::Bmi2),
            _=>None
        }
    }
    /// Encoding requirements only; no cryptographic computation or CPUID.
    pub fn crypto_feature(&self)->Option<CpuFeature>{
        match self.op{
            Op::CryptoXmm{kind:CryptoKind::AesInverseMix|CryptoKind::AesEncrypt|CryptoKind::AesEncryptLast|CryptoKind::AesDecrypt|CryptoKind::AesDecryptLast|CryptoKind::AesKeygen,..}=>Some(CpuFeature::Aes),
            Op::CryptoXmm{kind:CryptoKind::CarrylessMultiply,..}=>Some(CpuFeature::Pclmulqdq),
            Op::CryptoXmm{..}=>Some(CpuFeature::Sha),
            Op::Galois{..}=>Some(CpuFeature::Gfni),
            // VEX.128 uses the original AES/PCLMUL feature with AVX;
            // VEX.256 and EVEX forms require the respective vector extension.
            Op::VectorCrypto{kind,width,evex,..}=>Some(match (kind==CryptoKind::CarrylessMultiply,evex||width!=VectorWidth::Bits128){
                (true,true)=>CpuFeature::Vpclmulqdq,(true,false)=>CpuFeature::Pclmulqdq,
                (false,true)=>CpuFeature::Vaes,(false,false)=>CpuFeature::Aes
            }),
            _=>None
        }
    }
    pub fn adx_feature(&self)->Option<CpuFeature>{
        match self.op{Op::AddCarryChain{..}=>Some(CpuFeature::Adx),_=>None}
    }
    pub fn avx_feature(&self)->Option<CpuFeature>{
        match self.op{Op::ScalarIntFpConvert{..}=>Some(CpuFeature::Avx512F),Op::VexGather{..}=>Some(CpuFeature::Avx2),Op::VectorGatherScatter{..}=>Some(CpuFeature::Avx512F),Op::VectorIntFpConvert{feature,..}=>Some(feature),Op::VectorFpConvert{..}|Op::VectorFpPermute{..}|Op::VectorFpShuffle{..}=>Some(CpuFeature::Avx512F),Op::VectorMove{feature,..}=>Some(feature),Op::ScalarFpArithmetic{..}|Op::VectorFpCompare{..}|Op::VectorFpCompareFlags{..}=>Some(CpuFeature::Avx512F),Op::VectorFpClass{..}=>Some(CpuFeature::Avx512Dq),Op::VectorReduction{feature,..}=>Some(feature),Op::VectorDecompose{..}|Op::VectorRoot{..}|Op::VectorArithmetic{..}=>Some(CpuFeature::Avx512F),Op::VectorLogical{feature,..}|Op::VexVectorBlend{feature,..}|Op::VectorBlend{feature,..}|Op::VexVectorBroadcast{feature,..}|Op::VectorBroadcast{feature,..}|Op::VectorFloatBlockTransfer{feature,..}|Op::VectorBlockTransfer{feature,..}=>Some(feature),Op::WideOrganize{..}|Op::WideShift{..}|Op::WideAbsolute{..}|Op::VectorRotate{..}|Op::WideCompare{..}=>Some(CpuFeature::Avx512F),Op::WideArithmetic{feature,..}=>Some(feature),Op::VectorIntersection{..}=>Some(CpuFeature::Avx512Vp2intersect),Op::VectorConflict{..}=>Some(CpuFeature::Avx512Cd),Op::VectorTernaryLogic{..}=>Some(CpuFeature::Avx512F),Op::VectorBitShuffleMask{..}=>Some(CpuFeature::Avx512BitAlg),Op::VectorPopulation{feature,..}=>Some(feature),Op::DoubleWideShift{..}|Op::VectorCompact{..}|Op::DoubleWordShift{..}=>Some(CpuFeature::Avx512Vbmi2),Op::ByteBroadcastGpr{..}=>Some(CpuFeature::Avx512Bw),Op::ByteOrganize{feature,..}|Op::VectorMaskConvert{feature,..}|Op::VectorMaskTest{feature,..}|Op::MaskShift{feature,..}|Op::MaskUnpack{feature,..}|Op::MaskCompute{feature,..}|Op::MaskTest{feature,..}|Op::MaskTransfer{feature,..}=>Some(feature),Op::BwAggregate{..}|Op::BwConvert{..}|Op::BwPack{..}|Op::BwShift{..}|Op::BwCompare{..}|Op::WordOrganize{..}|Op::WordBroadcastGpr{..}=>Some(CpuFeature::Avx512Bw),Op::LegacyHalfConvert{evex:false,..}=>Some(CpuFeature::F16c),Op::LegacyHalfConvert{evex:true,..}=>Some(CpuFeature::Avx512F),Op::MoveHalf{..}|Op::MoveHalfWord{..}|Op::ComplexHalf{..}|Op::HalfMath{..}|Op::HalfCompare{..}|Op::HalfClass{..}|Op::HalfCompareFlags{..}|Op::PackedHalfInteger{..}|Op::HalfInteger{..}|Op::ScalarConvertHalf{..}|Op::ConvertHalf{..}|Op::FusedHalf{..}|Op::ControlledHalf{..}|Op::PackedHalf{..}=>Some(CpuFeature::Avx512Fp16),Op::Bf16{..}=>Some(CpuFeature::Avx512Bf16),Op::DotProduct{evex:false,..}=>Some(CpuFeature::AvxVnni),Op::DotProduct{evex:true,..}=>Some(CpuFeature::Avx512Vnni),Op::Galois{encoding:GaloisEncoding::Vex,..}|Op::VectorCrypto{evex:false,..}=>Some(CpuFeature::Avx),Op::Galois{encoding:GaloisEncoding::Evex,..}|Op::VectorCrypto{evex:true,..}=>Some(CpuFeature::Avx512F),Op::FusedFloat{..}=>Some(CpuFeature::Fma),Op::AvxFloat{..}|Op::AvxZero{..}=>Some(CpuFeature::Avx),Op::AvxInteger{feature,..}|Op::EvexExtension{feature,..}=>Some(feature),Op::EvexFloat{..}|Op::EvexBroadcast{..}|Op::EvexInteger{..}|Op::MaskWord{..}=>Some(CpuFeature::Avx512F),_=>None}
    }
    /// Selected SSE/SSE2 encoding requirement, independent of the host CPU.
    pub fn sse_feature(&self)->Option<CpuFeature>{
        match self.op{
            Op::Sse{format:FloatFormat::PackedSingle|FloatFormat::ScalarSingle,..}=>Some(CpuFeature::Sse),
            Op::Sse{format:FloatFormat::PackedDouble|FloatFormat::ScalarDouble,..}|Op::PackedInteger{..}|Op::ScalarConvert{float_bits:64,..}=>Some(CpuFeature::Sse2),
            Op::ScalarConvert{float_bits:32,..}=>Some(CpuFeature::Sse),
            Op::HorizontalFloat{..}=>Some(CpuFeature::Sse3),
            Op::ExtendedPacked{feature,..}=>Some(feature),
            Op::RoundFloat{..}=>Some(CpuFeature::Sse41),
            _=>None
        }
    }
    /// Selected count feature requirements, not a complete ISA inventory.
    pub fn count_feature(&self)->Option<FeatureRequirement>{
        let (feature,without)=match self.op{
            Op::CountBits{kind:CountKind::Population,..}=>(CpuFeature::Popcnt,WithoutFeature::InvalidOpcode),
            Op::CountBits{kind:CountKind::LeadingZeros,..}=>(CpuFeature::Lzcnt,WithoutFeature::BitScan{reverse:true}),
            Op::CountBits{kind:CountKind::TrailingZeros,..}=>(CpuFeature::Bmi1,WithoutFeature::BitScan{reverse:false}),
            _=>return None
        };
        Some(FeatureRequirement{feature,without})
    }
    /// Encoded LOCK versus implicit memory XCHG locking; not a runtime atomicity guarantee.
    pub fn lock_kind(&self)->LockKind{
        if self.locked{LockKind::Explicit}
        else if matches!(self.op,Op::Exchange{kind:ExchangeKind::Xchg,destination:Operand::Memory(_),..}){LockKind::Implicit}
        else{LockKind::None}
    }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stop{Complete,Unsupported{offset:usize},Truncated{offset:usize}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Page{pub instructions:Vec<Instruction>,pub consumed:usize,pub stop:Stop}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Length,AddressOverflow}
fn validate(mode:Mode,pc:u64,n:usize)->Result<(),Error>{
    if n==0||n>MAX_BYTES{return Err(Error::Length);}
    let end=pc.checked_add(n as u64).ok_or(Error::AddressOverflow)?;
    if mode==Mode::X86&&end>u64::from(u32::MAX)+1{return Err(Error::AddressOverflow);}
    Ok(())
}
fn target(mode:Mode,next:u64,delta:i64)->Target{
    let v=i128::from(next)+i128::from(delta);
    let max=if mode==Mode::X86{i128::from(u32::MAX)}else{i128::from(u64::MAX)};
    if v<0||v>max{Target::Overflow}else{Target::Address(v as u64)}
}
#[derive(Debug,Clone,Copy)]
enum Local{Unsupported,Truncated}
fn take(b:&[u8],start:usize,n:usize)->Result<&[u8],Local>{
    b.get(start..start+n).ok_or(Local::Truncated)
}
fn modrm(mode:Mode,pc:u64,b:&[u8],mut i:usize,rex:u8,address_override:bool)->Result<(usize,u8,Operand),Local>{
    let m=take(b,i,1)?[0];i+=1;
    let form=m>>6;let raw=m&7;
    let reg=((m>>3)&7)|(((rex>>2)&1)<<3);
    let extension=(rex&1)<<3;
    if form==3{
        if address_override{return Err(Local::Unsupported);}
        return Ok((i,reg,Operand::Register(raw|extension)));
    }
    // 32-bit mode with 67 uses the legacy 16-bit ModRM table, never SIB.
    if mode==Mode::X86&&address_override{
        let (base,index)=match raw{
            0=>(Base::Register(3),Some(6)),1=>(Base::Register(3),Some(7)),
            2=>(Base::Register(5),Some(6)),3=>(Base::Register(5),Some(7)),
            4=>(Base::Register(6),None),5=>(Base::Register(7),None),
            6 if form==0=>(Base::None,None),6=>(Base::Register(5),None),_ =>(Base::Register(3),None)
        };
        let displacement=if form==0&&raw==6||form==2{
            let v=u16::from_le_bytes(take(b,i,2)?.try_into().unwrap());i+=2;
            if base==Base::None{i64::from(v)}else{i64::from(v as i16)}
        }else if form==1{let v=take(b,i,1)?[0] as i8;i+=1;i64::from(v)}else{0};
        return Ok((i,reg,Operand::Memory(Memory{base,index,scale:1,displacement,rip_target:None})));
    }
    let mut base=Base::Register(raw|extension);
    let mut index=None;let mut scale=1;
    let mut disp32=form==2;
    if raw==4{
        let sib=take(b,i,1)?[0];i+=1;
        let ix=(sib>>3)&7;
        if ix!=4||rex&2!=0{index=Some(ix|(((rex>>1)&1)<<3));scale=1<<(sib>>6);}
        let bs=sib&7;
        base=if form==0&&bs==5{disp32=true;Base::None}else{Base::Register(bs|extension)};
    }else if form==0&&raw==5{
        disp32=true;
        base=if mode==Mode::X64{if address_override{Base::Eip}else{Base::Rip}}else{Base::None};
    }
    let displacement=if disp32{
        let v=u32::from_le_bytes(take(b,i,4)?.try_into().unwrap());i+=4;
        if (mode==Mode::X86||address_override)&&base==Base::None{i64::from(v)}else{i64::from(v as i32)}
    }else if form==1{
        let v=take(b,i,1)?[0] as i8;i+=1;i64::from(v)
    }else{0};
    // Provisional RIP target; trailing-immediate forms must finish it at instruction end.
    let rip_target=ip_target(mode,base,pc+i as u64,displacement);
    Ok((i,reg,Operand::Memory(Memory{base,index,scale,displacement,rip_target})))
}
// EIP-relative effective addresses are reduced modulo 2^32 and zero-extended.
// Existing RIP coordinates retain the checked (non-wrapping) policy.
fn ip_target(mode:Mode,base:Base,next:u64,delta:i64)->Option<Target>{
    match base{
        Base::Rip=>Some(target(mode,next,delta)),
        Base::Eip=>Some(Target::Address(u64::from((next as u32).wrapping_add(delta as u32)))),
        _=>None
    }
}
fn finish_rip(mode:Mode,pc:u64,end:usize,operand:Operand)->Operand{
    match operand{
        Operand::Memory(mut m) if matches!(m.base,Base::Rip|Base::Eip)=>{
            m.rip_target=ip_target(mode,m.base,pc+end as u64,m.displacement);
            Operand::Memory(m)
        }
        _=>operand
    }
}
fn immediate(b:&[u8],i:usize,n:usize,width:u8)->Result<Immediate,Local>{
    let raw=match n{1=>u64::from(take(b,i,1)?[0]),2=>u64::from(u16::from_le_bytes(take(b,i,2)?.try_into().unwrap())),4=>u64::from(u32::from_le_bytes(take(b,i,4)?.try_into().unwrap())),_=>return Err(Local::Unsupported)};
    let extended=if n==1{(raw as i8 as i64) as u64}else if width==64{(raw as i32 as i64) as u64}else{raw};
    Ok(Immediate{encoded_bits:(n*8) as u8,raw,value:match width{8=>extended&255,16=>extended&65535,32=>extended&0xffff_ffff,_=>extended}})
}
// HighByte stores the parent register index (0=AH, 1=CH, 2=DH, 3=BH).
fn byte_register(index:u8,rex:u8)->Operand{
    if rex==0&&(4..8).contains(&index){Operand::HighByte(index-4)}else{Operand::Register(index)}
}
fn byte_operand(operand:Operand,rex:u8)->Operand{
    match operand{Operand::Register(index)=>byte_register(index,rex),_=>operand}
}
fn xmm_operand(op:Operand)->Result<XmmOperand,Local>{
    match op{Operand::Register(r)=>Ok(XmmOperand::Register(r)),Operand::Memory(m)=>Ok(XmmOperand::Memory(m)),_=>Err(Local::Unsupported)}
}
fn sse_kind(opcode:u8)->Option<SseKind>{match opcode{
    0x10|0x11=>Some(SseKind::MoveUnaligned),0x28|0x29=>Some(SseKind::MoveAligned),
    0x51=>Some(SseKind::Sqrt),0x54=>Some(SseKind::And),0x55=>Some(SseKind::AndNot),0x56=>Some(SseKind::Or),0x57=>Some(SseKind::Xor),
    0x58=>Some(SseKind::Add),0x59=>Some(SseKind::Mul),0x5c=>Some(SseKind::Sub),0x5d=>Some(SseKind::Min),0x5e=>Some(SseKind::Div),0x5f=>Some(SseKind::Max),_=>None
}}
fn packed_kind(op:u8)->Option<(PackedKind,Option<u8>)>{
    use PackedKind::*;
    Some(match op{
        0xfc=>(Add,Some(8)),0xfd=>(Add,Some(16)),0xfe=>(Add,Some(32)),0xd4=>(Add,Some(64)),
        0xf8=>(Sub,Some(8)),0xf9=>(Sub,Some(16)),0xfa=>(Sub,Some(32)),0xfb=>(Sub,Some(64)),
        0x74=>(Equal,Some(8)),0x75=>(Equal,Some(16)),0x76=>(Equal,Some(32)),
        0x64=>(GreaterSigned,Some(8)),0x65=>(GreaterSigned,Some(16)),0x66=>(GreaterSigned,Some(32)),
        0xdb=>(And,None),0xdf=>(AndNot,None),0xeb=>(Or,None),0xef=>(Xor,None),
        0x6f|0x7f=>(MoveAligned,None),_=>return None
    })
}
fn conversion_rm(rm:Operand,gpr:bool)->Result<ConversionOperand,Local>{
    match rm{Operand::Register(r)=>Ok(if gpr{ConversionOperand::Gpr(r)}else{ConversionOperand::Xmm(r)}),Operand::Memory(m)=>Ok(ConversionOperand::Memory(m)),_=>Err(Local::Unsupported)}
}
fn extended_packed_kind(op:u8)->Option<(ExtendedPackedKind,Option<u8>,CpuFeature)>{
    use ExtendedPackedKind::*;
    Some(match op{
        0x00=>(ShuffleBytes,Some(8),CpuFeature::Ssse3),
        0x01=>(HorizontalAdd,Some(16),CpuFeature::Ssse3),0x02=>(HorizontalAdd,Some(32),CpuFeature::Ssse3),
        0x05=>(HorizontalSub,Some(16),CpuFeature::Ssse3),0x06=>(HorizontalSub,Some(32),CpuFeature::Ssse3),
        0x1c=>(Abs,Some(8),CpuFeature::Ssse3),0x1d=>(Abs,Some(16),CpuFeature::Ssse3),0x1e=>(Abs,Some(32),CpuFeature::Ssse3),
        0x17=>(Test,None,CpuFeature::Sse41),0x29=>(Equal,Some(64),CpuFeature::Sse41),
        0x40=>(MultiplyLow,Some(32),CpuFeature::Sse41),0x37=>(GreaterSigned,Some(64),CpuFeature::Sse42),
        _=>return None
    })
}
fn vector_operand(rm:Operand)->Result<VectorOperand,Local>{
    match rm{Operand::Register(r)=>Ok(VectorOperand::Register(r)),Operand::Memory(m)=>Ok(VectorOperand::Memory(m)),_=>Err(Local::Unsupported)}
}
// Selected VEX maps 1/2/3, canonical W=0 only; inverted extension and vvvv fields.
// Address offsets are relative to the original instruction start.
fn dot_product_kind(map:u8,opcode:u8)->Option<(DotProductKind,bool)>{
    match (map,opcode){
        (2,0x50)=>Some((DotProductKind::UnsignedSignedBytes,false)),
        (2,0x51)=>Some((DotProductKind::UnsignedSignedBytes,true)),
        (2,0x52)=>Some((DotProductKind::SignedWords,false)),
        (2,0x53)=>Some((DotProductKind::SignedWords,true)),
        _=>None
    }
}
fn galois_kind(map:u8,opcode:u8)->Option<GaloisKind>{
    match (map,opcode){(2,0xcf)=>Some(GaloisKind::MultiplyBytes),(3,0xce)=>Some(GaloisKind::Affine),(3,0xcf)=>Some(GaloisKind::AffineInverse),_=>None}
}
fn vector_crypto_kind(map:u8,opcode:u8)->Option<CryptoKind>{
    match (map,opcode){
        (2,0xdc)=>Some(CryptoKind::AesEncrypt),(2,0xdd)=>Some(CryptoKind::AesEncryptLast),
        (2,0xde)=>Some(CryptoKind::AesDecrypt),(2,0xdf)=>Some(CryptoKind::AesDecryptLast),
        (3,0x44)=>Some(CryptoKind::CarrylessMultiply),_=>None
    }
}
fn vex(mode:Mode,pc:u64,b:&[u8],i:usize,address_override:bool)->Result<(usize,Op),Local>{
    let first=take(b,i+1,1)?[0];
    // In 32-bit mode C4/C5 may be LES/LDS; only accept unambiguous VEX.
    if mode==Mode::X86&&first&0xc0!=0xc0{return Err(Local::Unsupported);}
    let (at,rex,fields,map)=if b[i]==0xc5{
        (i+2,0x40|(((!first>>7)&1)<<2),first,1)
    }else{
        let map=first&31;
        if !(1..=3).contains(&map){return Err(Local::Unsupported);}
        let fields=take(b,i+2,1)?[0];
        (i+3,0x40|((!first>>5)&7),fields,map)
    };
    let v=(!fields>>3)&15;
    if mode==Mode::X86&&(rex&7!=0||v>=8){return Err(Local::Unsupported);}
    let wide=fields&4!=0;
    let pp=fields&3;
    let opcode=take(b,at,1)?[0];
    let width=if wide{VectorWidth::Bits256}else{VectorWidth::Bits128};
    // AVX2 VSIB gather: mandatory 66, vector progress mask in vvvv.
    // A 16-bit address override cannot encode VSIB.
    if map==2&&matches!(opcode,0x90..=0x93){
        if pp!=1||(mode==Mode::X86&&address_override){return Err(Local::Unsupported);}
        let floating=opcode&2!=0;
        let index_bits=32u8<<(opcode&1);
        let data_bits=32u8<<(fields>>7);
        let data_width=if data_bits<index_bits{VectorWidth::Bits128}else{width};
        let index_width=if index_bits<data_bits{VectorWidth::Bits128}else{width};
        let lanes=((if wide{256u16}else{128})/u16::from(data_bits.max(index_bits))) as u8;
        let mut end=at+1;
        let raw=take(b,end,1)?[0];end+=1;
        let form=raw>>6;
        if form==3||raw&7!=4{return Err(Local::Unsupported);}
        let destination=((raw>>3)&7)|(((rex>>2)&1)<<3);
        let sib=take(b,end,1)?[0];end+=1;
        let vector_index=((sib>>3)&7)|(((rex>>1)&1)<<3);
        if destination==vector_index||destination==v||vector_index==v{return Err(Local::Unsupported);}
        let bs=sib&7;
        let base=if form==0&&bs==5{Base::None}else{Base::Register(bs|((rex&1)<<3))};
        let displacement=if form==2||base==Base::None{
            let d=u32::from_le_bytes(take(b,end,4)?.try_into().unwrap());end+=4;
            if (mode==Mode::X86||address_override)&&base==Base::None{i64::from(d)}else{i64::from(d as i32)}
        }else if form==1{
            let d=take(b,end,1)?[0] as i8;end+=1;i64::from(d)
        }else{0};
        let memory=VsibMemory{base,vector_index,index_bits,index_width,scale:1<<(sib>>6),displacement};
        return Ok((end,Op::VexGather{floating,width,data_width,data_bits,lanes,destination,memory,mask_vector:v}));
    }
    // Canonical VEX.66.0F38.W0 broadcasts. Floating scalar memory forms
    // require AVX; their register alternatives require AVX2.
    if map==2&&matches!(opcode,0x18|0x19|0x1a|0x58|0x59|0x5a|0x78|0x79){
        if pp!=1||fields&0x80!=0||v!=0{return Err(Local::Unsupported);}
        let (floating,lane_bits,block_bits,min_wide,memory_only)=match opcode{
            0x18=>(true,Some(32),32,false,false),
            0x19=>(true,Some(64),64,true,false),
            0x1a=>(true,None,128,true,true),
            0x58=>(false,Some(32),32,false,false),
            0x59=>(false,Some(64),64,false,false),
            0x5a=>(false,None,128,true,true),
            0x78=>(false,Some(8),8,false,false),
            _=>(false,Some(16),16,false,false)
        };
        if min_wide&&!wide{return Err(Local::Unsupported);}
        let raw=take(b,at+1,1)?[0];let register=raw>>6==3;
        if memory_only&&register{return Err(Local::Unsupported);}
        let (end,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let source=vector_operand(finish_rip(mode,pc,end,rm))?;
        let feature=if floating&&!register{CpuFeature::Avx}else{CpuFeature::Avx2};
        return Ok((end,Op::VexVectorBroadcast{floating,width,lane_bits,block_bits,destination,source,feature}));
    }
    // F16C: W0, reserved vvvv; narrowing reverses ModRM operand order.
    if matches!((map,opcode),(2,0x13)|(3,0x1d)){
        if pp!=1||fields&0x80!=0||v!=0{return Err(Local::Unsupported);}
        let to_half=opcode==0x1d;
        let (at,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let immediate=if to_half{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(to_half);
        let reg=VectorOperand::Register(reg);
        let rm=vector_operand(finish_rip(mode,pc,end,rm))?;
        let (destination,source,destination_width,source_width)=if to_half{(rm,reg,VectorWidth::Bits128,width)}else{(reg,rm,width,VectorWidth::Bits128)};
        return Ok((end,Op::LegacyHalfConvert{to_half,evex:false,width,destination_width,source_width,destination,source,immediate,mask:WriteMask::None,control:HalfControl::Default}));
    }
    // AVX-VNNI: VEX.66.0F38.W0; no EVEX mask or broadcast.
    if let Some((kind,saturating))=dot_product_kind(map,opcode){
        if pp!=1||fields&0x80!=0{return Err(Local::Unsupported);}
        let (end,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        return Ok((end,Op::DotProduct{kind,saturating,width,evex:false,destination,source1:v,source2:vector_operand(rm)?,mask:WriteMask::None,broadcast:false}));
    }
    // GFNI: W0 multiplication, W1 affine transforms; VEX has no writemask.
    if let Some(kind)=galois_kind(map,opcode){
        let immediate=kind!=GaloisKind::MultiplyBytes;
        if pp!=1||(fields&0x80!=0)!=immediate{return Err(Local::Unsupported);}
        let (at,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let control=if immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate);
        return Ok((end,Op::Galois{kind,encoding:GaloisEncoding::Vex,width,destination,source1:Some(v),source2:vector_operand(finish_rip(mode,pc,end,rm))?,control,mask:WriteMask::None,broadcast:false}));
    }
    // Selected canonical W=0, mandatory 66 vector crypto forms.
    if let Some(kind)=vector_crypto_kind(map,opcode){
        if pp!=1||fields&0x80!=0{return Err(Local::Unsupported);}
        let (at,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let immediate=kind==CryptoKind::CarrylessMultiply;
        let control=if immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate);
        return Ok((end,Op::VectorCrypto{kind,width,evex:false,destination,source1:v,source2:vector_operand(finish_rip(mode,pc,end,rm))?,control}));
    }
    // FMA3 VEX map 0F38, mandatory 66; W selects single/double.
    // Destination is also an input. Preserve encoded order rather than
    // reordering or evaluating fused arithmetic.
    if map==2&&matches!(opcode,0x96..=0x9f|0xa6..=0xaf|0xb6..=0xbf){
        if pp!=1{return Err(Local::Unsupported);}
        let order=match opcode>>4{9=>FmaOrder::Order132,10=>FmaOrder::Order213,_=>FmaOrder::Order231};
        let low=opcode&15;
        let scalar=low>=9&&low&1!=0;
        if scalar&&wide{return Err(Local::Unsupported);}
        let kind=match low{
            6=>FmaKind::AddSub,7=>FmaKind::SubAdd,8|9=>FmaKind::Add,
            10|11=>FmaKind::Sub,12|13=>FmaKind::NegAdd,_=>FmaKind::NegSub
        };
        let format=match (fields>>7,scalar){
            (0,false)=>FloatFormat::PackedSingle,(1,false)=>FloatFormat::PackedDouble,
            (0,true)=>FloatFormat::ScalarSingle,_=>FloatFormat::ScalarDouble
        };
        let (end,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        return Ok((end,Op::FusedFloat{kind,order,format,width,destination,source1:v,source2:vector_operand(rm)?}));
    }
    // MULX: VEX.F2.0F38.W0/W1 F6, two GPR outputs, implicit DX input.
    if map==2&&opcode==0xf6{
        if pp!=3||wide||mode==Mode::X86&&fields&0x80!=0{return Err(Local::Unsupported);}
        let bits=if fields&0x80!=0{64}else{32};
        let (end,high_destination,source)=modrm(mode,pc,b,at+1,rex,address_override)?;
        return Ok((end,Op::MultiplyUnsignedDouble{width:bits,high_destination,low_destination:v,source,implicit_source:2}));
    }
    // Selected BMI GPR encodings. W=1 is canonical only in long mode.
    // L=0 is required; pp and map select distinct integer operations.
    if map==2&&matches!(opcode,0xf2|0xf3|0xf5|0xf7){
        if wide||mode==Mode::X86&&fields&0x80!=0{return Err(Local::Unsupported);}
        let bits=if fields&0x80!=0{64}else{32};
        if opcode==0xf3{
            if pp!=0||rex&4!=0{return Err(Local::Unsupported);}
            let (end,group,source)=modrm(mode,pc,b,at+1,rex,address_override)?;
            let kind=match group{1=>BmiUnaryKind::ResetLowest,2=>BmiUnaryKind::MaskLowest,3=>BmiUnaryKind::IsolateLowest,_=>return Err(Local::Unsupported)};
            return Ok((end,Op::BmiUnary{kind,width:bits,destination:v,source}));
        }
        let (kind,v_first)=match (opcode,pp){
            (0xf2,0)=>(BmiKind::AndNot,true),
            (0xf7,0)=>(BmiKind::Extract,false),
            (0xf5,0)=>(BmiKind::ZeroHigh,false),
            (0xf5,3)=>(BmiKind::Deposit,true),
            (0xf5,2)=>(BmiKind::ExtractParallel,true),
            (0xf7,1)=>(BmiKind::ShiftLeft,false),
            (0xf7,3)=>(BmiKind::ShiftRight,false),
            (0xf7,2)=>(BmiKind::ShiftArithmetic,false),
            _=>return Err(Local::Unsupported)
        };
        let (end,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let (source1,source2)=if v_first{(Operand::Register(v),rm)}else{(rm,Operand::Register(v))};
        return Ok((end,Op::BmiBinary{kind,width:bits,destination,source1,source2}));
    }
    if map==3&&opcode==0xf0{
        if pp!=3||wide||v!=0||mode==Mode::X86&&fields&0x80!=0{return Err(Local::Unsupported);}
        let bits=if fields&0x80!=0{64}else{32};
        let (at,destination,source)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let count=take(b,at,1)?[0];let end=at+1;
        return Ok((end,Op::RotateRightImmediate{width:bits,destination,source:finish_rip(mode,pc,end,source),count}));
    }
    // Immediate opmask shifts, VEX.66.0F3A.L0. W selects width
    // within the byte/word or dword/qword opcode pair.
    if map==3&&matches!(opcode,0x30..=0x33){
        if pp!=1||wide||v!=0||rex&7!=0||address_override{return Err(Local::Unsupported);}
        let w=fields&0x80!=0;
        let bits=match (opcode&1,w){(0,false)=>8,(0,true)=>16,(1,false)=>32,_=>64};
        let feature=match bits{8=>CpuFeature::Avx512Dq,16=>CpuFeature::Avx512F,_=>CpuFeature::Avx512Bw};
        let raw=take(b,at+1,1)?[0];
        if raw>>6!=3{return Err(Local::Unsupported);}
        let count=take(b,at+2,1)?[0];
        return Ok((at+3,Op::MaskShift{left:opcode&2!=0,bits,destination:(raw>>3)&7,source:raw&7,count,feature}));
    }
    // Mask concatenation (not vector interleaving): source1 is the high
    // half and source2 the low half. Canonical W0 VEX2 / W1 VEX3.
    if map==1&&opcode==0x4b{
        let w=b[i]==0xc4&&fields&0x80!=0;
        if !wide||v>=8||rex&7!=0||address_override||!w&&b[i]!=0xc5{return Err(Local::Unsupported);}
        let (input_bits,feature)=match (w,pp){
            (false,1)=>(8,CpuFeature::Avx512F),
            (false,0)=>(16,CpuFeature::Avx512Bw),
            (true,0)=>(32,CpuFeature::Avx512Bw),
            _=>return Err(Local::Unsupported)
        };
        let raw=take(b,at+1,1)?[0];
        if raw>>6!=3{return Err(Local::Unsupported);}
        return Ok((at+2,Op::MaskUnpack{input_bits,output_bits:input_bits*2,destination:(raw>>3)&7,source1:v,source2:raw&7,feature}));
    }
    // Opmask operations are VEX-encoded but require AVX512 features, not VL.
    // W in a VEX2 prefix is implicit zero (bit 7 is inverted R).
    if map==1&&matches!(opcode,0x41|0x42|0x44|0x45|0x46|0x47|0x4a|0x90..=0x93|0x98|0x99){
        let w=b[i]==0xc4&&fields&0x80!=0;
        let transfer=matches!(opcode,0x90..=0x93);
        let bits=if matches!(opcode,0x92|0x93){
            match (w,pp){(false,1)=>8,(false,0)=>16,(false,3)=>32,(true,3)=>64,_=>return Err(Local::Unsupported)}
        }else{match (w,pp){(false,1)=>8,(false,0)=>16,(true,1)=>32,(true,0)=>64,_=>return Err(Local::Unsupported)}};
        let feature=match bits{8=>CpuFeature::Avx512Dq,16 if matches!(opcode,0x4a|0x99)=>CpuFeature::Avx512Dq,16=>CpuFeature::Avx512F,_=>CpuFeature::Avx512Bw};
        if transfer{
            if wide||v!=0||mode==Mode::X86&&bits==64&&matches!(opcode,0x92|0x93){return Err(Local::Unsupported);}
            let raw=take(b,at+1,1)?[0];let register=raw>>6==3;
            if address_override&&register||matches!(opcode,0x92|0x93)&&!register||opcode==0x91&&register{return Err(Local::Unsupported);}
            if opcode!=0x93&&rex&4!=0||register&&opcode!=0x92&&rex&1!=0||register&&rex&2!=0{return Err(Local::Unsupported);}
            let (end,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
            let (destination,source)=match (opcode,rm){
                (0x90,Operand::Register(r))=>(MaskOperand::K(reg),MaskOperand::K(r)),
                (0x90,Operand::Memory(m))=>(MaskOperand::K(reg),MaskOperand::Memory(m)),
                (0x91,Operand::Memory(m))=>(MaskOperand::Memory(m),MaskOperand::K(reg)),
                (0x92,Operand::Register(r))=>(MaskOperand::K(reg),MaskOperand::Gpr(r)),
                (0x93,Operand::Register(r))=>(MaskOperand::Gpr(reg),MaskOperand::K(r)),
                _=>return Err(Local::Unsupported)
            };
            return Ok((end,Op::MaskTransfer{bits,destination,source,feature}));
        }
        // Canonical register-only encodings: no R/X/B extension, W0 VEX2.
        if rex&7!=0||address_override||v>=8||!w&&b[i]!=0xc5{return Err(Local::Unsupported);}
        let test=matches!(opcode,0x98|0x99);
        let unary=opcode==0x44;
        if (unary||test)&&(wide||v!=0)||!unary&&!test&&!wide{return Err(Local::Unsupported);}
        let raw=take(b,at+1,1)?[0];
        if raw>>6!=3{return Err(Local::Unsupported);}
        let destination=(raw>>3)&7;let source2=raw&7;
        if test{return Ok((at+2,Op::MaskTest{or:opcode==0x98,bits,source1:destination,source2,feature}));}
        let kind=match opcode{0x41=>MaskOperation::And,0x42=>MaskOperation::AndNot,0x45=>MaskOperation::Or,0x46=>MaskOperation::Xnor,0x47=>MaskOperation::Xor,0x4a=>MaskOperation::Add,_=>MaskOperation::Not};
        let source1=if unary{None}else{Some(v)};
        if bits==16{
            let legacy=match kind{MaskOperation::And=>Some(MaskLogic::And),MaskOperation::Or=>Some(MaskLogic::Or),MaskOperation::Xor=>Some(MaskLogic::Xor),MaskOperation::Not=>Some(MaskLogic::Not),_=>None};
            if let Some(kind)=legacy{return Ok((at+2,Op::MaskWord{kind,destination,source1,source2}));}
        }
        return Ok((at+2,Op::MaskCompute{kind,bits,destination,source1,source2,feature}));
    }
    // Retain the previous W=0 restriction on every other selected VEX3 form.
    if b[i]==0xc4&&fields&0x80!=0{return Err(Local::Unsupported);}
    // Map 1 packed integer forms: 128-bit operations and both move widths
    // require AVX; 256-bit integer arithmetic/logic requires AVX2.
    if map==1{
        if let Some((mut packed,lane_bits))=packed_kind(opcode){
            let is_move=matches!(opcode,0x6f|0x7f);
            if pp==2&&is_move{packed=PackedKind::MoveUnaligned;}
            else if pp!=1{return Err(Local::Unsupported);}
            if is_move&&v!=0{return Err(Local::Unsupported);}
            let (end,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
            let reg=VectorOperand::Register(reg);let rm=vector_operand(rm)?;
            let (destination,source2)=if opcode==0x7f{(rm,reg)}else{(reg,rm)};
            let feature=if wide&&!is_move{CpuFeature::Avx2}else{CpuFeature::Avx};
            return Ok((end,Op::AvxInteger{kind:AvxIntegerKind::Packed(packed),width,lane_bits,destination,source1:if is_move{None}else{Some(v)},source2,control:None,feature}));
        }
    }
    if map==2{
        // Selected 256-bit forms only. VEX.128 equivalents remain excluded here.
        if pp!=1||!wide{return Err(Local::Unsupported);}
        let (kind,lane_bits,three)=match opcode{
            0x36=>(AvxIntegerKind::PermuteDwords,Some(32),true),
            0x00|0x01|0x02|0x05|0x06|0x1c|0x1d|0x1e|0x29|0x37|0x40=>{
                let (k,l,_)=extended_packed_kind(opcode).ok_or(Local::Unsupported)?;
                (AvxIntegerKind::Extended(k),l,!matches!(k,ExtendedPackedKind::Abs))
            },
            _=>return Err(Local::Unsupported)
        };
        if !three&&v!=0{return Err(Local::Unsupported);}
        let (end,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        return Ok((end,Op::AvxInteger{kind,width,lane_bits,destination:VectorOperand::Register(reg),source1:if three{Some(v)}else{None},source2:vector_operand(rm)?,control:None,feature:CpuFeature::Avx2}));
    }
    if map==3&&matches!(opcode,0x0c..=0x0e|0x4a..=0x4c){
        // Canonical W0; WIG immediate aliases are outside this subset.
        if pp!=1{return Err(Local::Unsupported);}
        let (floating,lane_bits)=match opcode{0x0c|0x4a=>(true,32),0x0d|0x4b=>(true,64),0x0e=>(false,16),_=>(false,8)};
        let (imm_at,destination,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let raw=take(b,imm_at,1)?[0];let end=imm_at+1;
        let control=if opcode>=0x4a{
            let register=raw>>4;
            // Canonical low-register mask encoding in 32-bit mode.
            if mode==Mode::X86&&register>=8{return Err(Local::Unsupported);}
            VexBlendControl::VectorMask{register,raw}
        }else{VexBlendControl::Immediate{raw}};
        let feature=if !floating&&wide{CpuFeature::Avx2}else{CpuFeature::Avx};
        return Ok((end,Op::VexVectorBlend{floating,width,lane_bits,destination,source1:v,source2:vector_operand(finish_rip(mode,pc,end,rm))?,control,feature}));
    }
    if map==3{
        // VPBLENDD: both widths require AVX2, with an encoded imm8 mask.
        if pp!=1||opcode!=0x02{return Err(Local::Unsupported);}
        let (imm_at,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
        let control=take(b,imm_at,1)?[0];let end=imm_at+1;
        return Ok((end,Op::AvxInteger{kind:AvxIntegerKind::BlendDwords,width,lane_bits:Some(32),destination:VectorOperand::Register(reg),source1:Some(v),source2:vector_operand(finish_rip(mode,pc,end,rm))?,control:Some(control),feature:CpuFeature::Avx2}));
    }
    if opcode==0x77{
        if pp!=0||v!=0||rex&7!=0||address_override{return Err(Local::Unsupported);}
        return Ok((at+1,Op::AvxZero{kind:if wide{VectorZero::All}else{VectorZero::Upper}}));
    }
    let kind=sse_kind(opcode).ok_or(Local::Unsupported)?;
    let format=match pp{0=>FloatFormat::PackedSingle,1=>FloatFormat::PackedDouble,2=>FloatFormat::ScalarSingle,_=>FloatFormat::ScalarDouble};
    let scalar=pp>=2;
    let is_move=matches!(kind,SseKind::MoveAligned|SseKind::MoveUnaligned);
    let is_logic=matches!(kind,SseKind::And|SseKind::AndNot|SseKind::Or|SseKind::Xor);
    // Scalar moves have distinct merge/load/store forms, excluded here.
    if scalar&&(wide||is_move||is_logic){return Err(Local::Unsupported);}
    let three=!is_move&&(kind!=SseKind::Sqrt||scalar);
    if !three&&v!=0{return Err(Local::Unsupported);}
    let (end,reg,rm)=modrm(mode,pc,b,at+1,rex,address_override)?;
    let reg=VectorOperand::Register(reg);let rm=vector_operand(rm)?;
    let (destination,source2)=if matches!(opcode,0x11|0x29){(rm,reg)}else{(reg,rm)};
    Ok((end,Op::AvxFloat{kind,format,width,destination,source1:if three{Some(v)}else{None},source2}))
}
// Initial EVEX subset: long mode, map 1, full 512-bit packed float tuples.
// No broadcast, embedded rounding, SAE or AVX512VL/DQ/BW forms.
fn evex(mode:Mode,pc:u64,b:&[u8],i:usize,address_override:bool)->Result<(usize,Op),Local>{
    if mode!=Mode::X64{return Err(Local::Unsupported);}
    let p0=take(b,i+1,1)?[0];
    let map=p0&15;
    if !matches!(map,1..=3|5|6){return Err(Local::Unsupported);}
    let p1=take(b,i+2,1)?[0];
    if p1&4==0{return Err(Local::Unsupported);}
    // pp/W select different forms in floating and integer opcode families.
    // Do not reject an integer prefix before reading its opcode.
    let format=match (p1&3,p1>>7){
        (0,0)=>Some(FloatFormat::PackedSingle),(1,1)=>Some(FloatFormat::PackedDouble),_=>None
    };
    let p2=take(b,i+3,1)?[0];
    let broadcast=p2&0x10!=0;
    let k=p2&7;let zero=p2&0x80!=0;
    let mask=match (k,zero){(0,false)=>WriteMask::None,(0,true)=>return Err(Local::Unsupported),(k,false)=>WriteMask::Merge(k),(k,true)=>WriteMask::Zero(k)};
    let v=((!p1>>3)&15)|(((!p2>>3)&1)<<4);
    let opcode=take(b,i+4,1)?[0];
    // EVEX VSIB: index extension uses X and V', unlike ordinary SIB.
    // vvvv low four bits must be reserved; V' is NOT reserved here.
    if map==2&&p1&3==1&&matches!(opcode,0x90..=0x93|0xa0..=0xa3){
        if k==0||zero||broadcast||p1&0x78!=0x78{return Err(Local::Unsupported);}
        let scatter=opcode>=0xa0;
        let floating=opcode&2!=0;
        let index_bits=32u8<<(opcode&1);
        let data_bits=32u8<<(p1>>7);
        let ll=(p2>>5)&3;
        let (width,vector_bits)=match ll{0=>(VectorWidth::Bits128,128u16),1=>(VectorWidth::Bits256,256),2=>(VectorWidth::Bits512,512),_=>return Err(Local::Unsupported)};
        let small=if ll==2{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let data_width=if data_bits<index_bits{small}else{width};
        let index_width=if index_bits<data_bits{small}else{width};
        let lanes=(vector_bits/u16::from(data_bits.max(index_bits))) as u8;
        let mut at=i+5;
        let raw=take(b,at,1)?[0];at+=1;
        let form=raw>>6;
        if form==3||raw&7!=4{return Err(Local::Unsupported);}
        let vector=((raw>>3)&7)|(((!p0>>7)&1)<<3)|(((!p0>>4)&1)<<4);
        let sib=take(b,at,1)?[0];at+=1;
        let vector_index=((sib>>3)&7)|(((!p0>>6)&1)<<3)|(((!p2>>3)&1)<<4);
        if !scatter&&vector==vector_index{return Err(Local::Unsupported);}
        let bs=sib&7;
        let base=if form==0&&bs==5{Base::None}else{Base::Register(bs|(((!p0>>5)&1)<<3))};
        let displacement=if form==2||base==Base::None{
            let d=u32::from_le_bytes(take(b,at,4)?.try_into().unwrap());at+=4;
            if address_override&&base==Base::None{i64::from(d)}else{i64::from(d as i32)}
        }else if form==1{
            let d=take(b,at,1)?[0] as i8;at+=1;i64::from(d)*i64::from(data_bits/8)
        }else{0};
        let memory=VsibMemory{base,vector_index,index_bits,index_width,scale:1<<(sib>>6),displacement};
        return Ok((at,Op::VectorGatherScatter{scatter,floating,width,data_width,data_bits,lanes,vector,memory,mask_register:k}));
    }
    // Scalar EVEX integer conversions: F3/F2 selects FP32/64; W selects GPR width.
    let scalar_int_fp=if map==1&&matches!(p1&3,2|3){match opcode{
        0x2a=>Some((ConversionKind::IntToFloat,true)),
        0x7b=>Some((ConversionKind::IntToFloat,false)),
        0x2d=>Some((ConversionKind::FloatToIntRounded,true)),
        0x79=>Some((ConversionKind::FloatToIntRounded,false)),
        0x2c=>Some((ConversionKind::FloatToIntTruncated,true)),
        0x78=>Some((ConversionKind::FloatToIntTruncated,false)),
        _=>None
    }}else{None};
    if let Some((kind,signed))=scalar_int_fp{
        if mask!=WriteMask::None{return Err(Local::Unsupported);}
        let to_float=kind==ConversionKind::IntToFloat;
        if !to_float&&(v!=0||p0&0x10==0){return Err(Local::Unsupported);}
        let float_bits=if p1&3==2{32}else{64};
        let int_bits=if p1&0x80!=0{64}else{32};
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let register=raw>>6==3;
        if to_float&&register&&p0&0x40==0{return Err(Local::Unsupported);}
        let control=if broadcast{
            if !register||to_float&&float_bits==64&&int_bits==32{return Err(Local::Unsupported);}
            if kind==ConversionKind::FloatToIntTruncated{
                if ll!=0{return Err(Local::Unsupported);}VectorFpControl::Sae
            }else{match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}}
        }else{if ll!=0{return Err(Local::Unsupported);}VectorFpControl::Default};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=if to_float{ConversionOperand::Xmm(reg|(((!p0>>4)&1)<<4))}else{ConversionOperand::Gpr(reg)};
        let source2=match rm{
            Operand::Register(r)=>if to_float{ConversionOperand::Gpr(r)}else{ConversionOperand::Xmm(r|(((!p0>>6)&1)<<4))},
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=i64::from(if to_float{int_bits}else{float_bits})/8;}ConversionOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ScalarIntFpConvert{kind,signed,float_bits,int_bits,destination,source1:if to_float{Some(v)}else{None},source2,control}));
    }
    // Packed integer/FP conversion. W and pp select distinct signedness and widths.
    let int_fp=if map==1{match (opcode,p1&3,p1>>7){
        (0x5b,0,0)=>Some((32,32,true,true,false)),
        (0xe6,2,0)=>Some((32,64,true,true,false)),
        (0x7a,3,0)=>Some((32,32,true,false,false)),
        (0x7a,2,0)=>Some((32,64,true,false,false)),
        (0x5b,0,1)=>Some((64,32,true,true,false)),
        (0xe6,2,1)=>Some((64,64,true,true,false)),
        (0x7a,3,1)=>Some((64,32,true,false,false)),
        (0x7a,2,1)=>Some((64,64,true,false,false)),
        (0x5b,1,0)=>Some((32,32,false,true,false)),
        (0x79,0,0)=>Some((32,32,false,false,false)),
        (0x5b,2,0)=>Some((32,32,false,true,true)),
        (0x78,0,0)=>Some((32,32,false,false,true)),
        (0xe6,3,1)=>Some((64,32,false,true,false)),
        (0x79,0,1)=>Some((64,32,false,false,false)),
        (0xe6,1,1)=>Some((64,32,false,true,true)),
        (0x78,0,1)=>Some((64,32,false,false,true)),
        (0x7b,1,0)=>Some((32,64,false,true,false)),
        (0x79,1,0)=>Some((32,64,false,false,false)),
        (0x7a,1,0)=>Some((32,64,false,true,true)),
        (0x78,1,0)=>Some((32,64,false,false,true)),
        (0x7b,1,1)=>Some((64,64,false,true,false)),
        (0x79,1,1)=>Some((64,64,false,false,false)),
        (0x7a,1,1)=>Some((64,64,false,true,true)),
        (0x78,1,1)=>Some((64,64,false,false,true)),
        _=>None
    }}else{None};
    if let Some((source_bits,destination_bits,to_float,signed,truncated))=int_fp{
        if v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let controlled=broadcast&&raw>>6==3;let bc=broadcast&&!controlled;
        let exact=to_float&&source_bits==32&&destination_bits==64;
        let control=if controlled{
            if exact{return Err(Local::Unsupported);}
            if truncated{if ll!=0{return Err(Local::Unsupported);}VectorFpControl::Sae}
            else{match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}}
        }else{VectorFpControl::Default};
        let (width,tuple)=if controlled{(VectorWidth::Bits512,64)}else{
            match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
        };
        let small=if width==VectorWidth::Bits512{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let destination_width=if destination_bits<source_bits{small}else{width};
        let source_width=if source_bits<destination_bits{small}else{width};
        let scale=if bc{i64::from(source_bits/8)}else if source_bits<destination_bits{tuple/2}else{tuple};
        let int_bits=if to_float{source_bits}else{destination_bits};
        let feature=if int_bits==64{CpuFeature::Avx512Dq}else{CpuFeature::Avx512F};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorIntFpConvert{to_float,signed,truncated,source_bits,destination_bits,width,destination_width,source_width,destination:reg|(((!p0>>4)&1)<<4),source2,mask,broadcast:bc,control,feature}));
    }
    // FP32 <-> FP64: packed mixed-width operands and scalar merge.
    let fp_convert=if map==1&&opcode==0x5a{match (p1&3,p1>>7){
        (0,0)=>Some((true,false)),(1,1)=>Some((false,false)),
        (2,0)=>Some((true,true)),(3,1)=>Some((false,true)),_=>None
    }}else{None};
    if let Some((widening,scalar))=fp_convert{
        if !scalar&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let ll=(p2>>5)&3;
        let controlled=broadcast&&register;let bc=broadcast&&!register;
        if scalar&&bc{return Err(Local::Unsupported);}
        let control=if controlled{
            if widening{if ll!=0{return Err(Local::Unsupported);}VectorFpControl::Sae}
            else{match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}}
        }else{VectorFpControl::Default};
        let (width,tuple)=if scalar{
            if !controlled&&ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if controlled{(VectorWidth::Bits512,64)}else{
            match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
        };
        let small=if width==VectorWidth::Bits512{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let (destination_width,source_width)=if widening{(width,small)}else{(small,width)};
        let scale=if scalar||bc{if widening{4}else{8}}else if widening{tuple/2}else{tuple};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorFpConvert{widening,scalar,width,destination_width,source_width,destination:reg|(((!p0>>4)&1)<<4),source1:if scalar{Some(v)}else{None},source2,mask,broadcast:bc,control}));
    }
    // Floating permutations: lane-local or full-vector, immediate or indexed.
    // I2 and T2 have distinct old-destination roles, not just merge masking.
    let fp_permute=match (map,opcode,p1&3,p1>>7){
        (3,0x04,1,0)|(3,0x05,1,1)=>Some((VectorFpPermuteKind::WithinLaneImmediate,true,true,false)),
        (2,0x0c,1,0)|(2,0x0d,1,1)=>Some((VectorFpPermuteKind::WithinLaneVariable,false,false,false)),
        (2,0x16,1,_)=>Some((VectorFpPermuteKind::AcrossLanesVariable,false,false,true)),
        (3,0x01,1,1)=>Some((VectorFpPermuteKind::AcrossLanesImmediate,true,true,true)),
        (2,0x77,1,_)=>Some((VectorFpPermuteKind::IndexDestination,false,false,false)),
        (2,0x7f,1,_)=>Some((VectorFpPermuteKind::TableDestination,false,false,false)),
        (3,0x23,1,_)=>Some((VectorFpPermuteKind::ShuffleBlocks128,false,true,true)),
        _=>None
    };
    if let Some((kind,unary,has_immediate,wide_only))=fp_permute{
        if unary&&v!=0{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0 if !wide_only=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let lane_bits=32u8<<(p1>>7);
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if has_immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(has_immediate);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorFpPermute{kind,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if unary{None}else{Some(v)},source2,immediate,mask,broadcast}));
    }
    // Lane-local FP shuffles/unpacks and unary duplicates, EVEX64.
    // VMOVDDUP has a special m64 tuple at VL128; no duplicate broadcasts.
    let fp_shuffle=if map==1{match (opcode,p1&3,p1>>7){
        (0xc6,0,0)|(0xc6,1,1)=>Some(VectorFpShuffleKind::Shuffle),
        (0x14,0,0)|(0x14,1,1)=>Some(VectorFpShuffleKind::UnpackLow),
        (0x15,0,0)|(0x15,1,1)=>Some(VectorFpShuffleKind::UnpackHigh),
        (0x12,2,0)=>Some(VectorFpShuffleKind::DuplicateLow),
        (0x16,2,0)=>Some(VectorFpShuffleKind::DuplicateHigh),
        (0x12,3,1)=>Some(VectorFpShuffleKind::DuplicateDouble),
        _=>None
    }}else{None};
    if let Some(kind)=fp_shuffle{
        let three=matches!(kind,VectorFpShuffleKind::Shuffle|VectorFpShuffleKind::UnpackLow|VectorFpShuffleKind::UnpackHigh);
        if !three&&(v!=0||broadcast){return Err(Local::Unsupported);}
        let ll=(p2>>5)&3;
        let (width,tuple)=match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let lane_bits=32u8<<(p1>>7);
        let scale=if broadcast{i64::from(lane_bits/8)}else if kind==VectorFpShuffleKind::DuplicateDouble&&ll==0{8}else{tuple};
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if kind==VectorFpShuffleKind::Shuffle{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate.is_some());
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorFpShuffle{kind,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if three{Some(v)}else{None},source2,immediate,mask,broadcast}));
    }
    // EVEX data movement: scalar register merge, scalar memory zero-upper,
    // and packed integer/float transfers. Preserve ordinary 512-bit FP Op.
    let ll=(p2>>5)&3;
    let movement=if map==1{match (opcode,p1&3,p1>>7){
        (0x10|0x11,2,0)=>Some((true,true,false,32,CpuFeature::Avx512F)),
        (0x10|0x11,3,1)=>Some((true,true,false,64,CpuFeature::Avx512F)),
        (0x10|0x11|0x28|0x29,0,0) if ll!=2=>Some((true,false,opcode==0x28||opcode==0x29,32,CpuFeature::Avx512F)),
        (0x10|0x11|0x28|0x29,1,1) if ll!=2=>Some((true,false,opcode==0x28||opcode==0x29,64,CpuFeature::Avx512F)),
        (0x6f|0x7f,1,w)=>Some((false,false,true,32u8<<w,CpuFeature::Avx512F)),
        (0x6f|0x7f,2,w)=>Some((false,false,false,32u8<<w,CpuFeature::Avx512F)),
        (0x6f|0x7f,3,w)=>Some((false,false,false,8u8<<w,CpuFeature::Avx512Bw)),
        _=>None
    }}else{None};
    if let Some((floating,scalar,aligned,lane_bits,feature))=movement{
        if broadcast{return Err(Local::Unsupported);}
        let (width,tuple)=if scalar{
            if ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,i64::from(lane_bits/8))
        }else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let store=matches!(opcode,0x11|0x29|0x7f);
        if (!scalar||!register)&&v!=0||store&&!register&&zero{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
        let rm=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let (destination,source2)=if store{(rm,reg)}else{(reg,rm)};
        return Ok((end,Op::VectorMove{floating,scalar,aligned,width,lane_bits,destination,source1:if scalar&&register{Some(v)}else{None},source2,mask,feature}));
    }
    // Canonical EVEX scalar FP32/64 arithmetic: upper XMM lanes
    // come from vvvv, bits above XMM are cleared. No memory broadcast.
    if map==1&&matches!(opcode,0x58|0x59|0x5c..=0x5f)&&matches!((p1&3,p1>>7),(2,0)|(3,1)){
        let kind=sse_kind(opcode).ok_or(Local::Unsupported)?;
        let ll=(p2>>5)&3;
        let at=i+5;let raw=take(b,at,1)?[0];
        let register=raw>>6==3;
        if broadcast&&!register{return Err(Local::Unsupported);}
        let control=if broadcast{
            if matches!(kind,SseKind::Min|SseKind::Max){
                if ll!=0{return Err(Local::Unsupported);}
                VectorFpControl::Sae
            }else{
                match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}
            }
        }else{
            if ll!=0{return Err(Local::Unsupported);}
            VectorFpControl::Default
        };
        let lane_bits=32u8<<(p1>>7);
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=i64::from(lane_bits/8);}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ScalarFpArithmetic{kind,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,control}));
    }
    // EVEX FP32/64 comparisons: mask destination vs status flags.
    // Canonical predicates and LL fields, no AVX10 additions.
    let compare=map==1&&opcode==0xc2&&matches!((p1&3,p1>>7),(0,0)|(1,1)|(2,0)|(3,1));
    let classify=map==3&&matches!(opcode,0x66|0x67)&&p1&3==1;
    let flags=map==1&&matches!(opcode,0x2e|0x2f)&&format.is_some();
    if compare||classify||flags{
        if zero||(flags&&mask!=WriteMask::None)||(!flags&&p0&0x90!=0x90)||(!compare&&v!=0){return Err(Local::Unsupported);}
        let scalar=flags||(compare&&p1&3>=2)||(classify&&opcode==0x67);
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let ll=(p2>>5)&3;
        let sae=broadcast&&register;
        let bc=broadcast&&!register;
        if (sae&&(classify||ll!=0))||(bc&&scalar){return Err(Local::Unsupported);}
        let (width,tuple)=if scalar{
            if ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if sae{(VectorWidth::Bits512,64)}else{
            match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
        };
        let lane_bits=32u8<<(p1>>7);
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let imm=if flags{0}else{take(b,at,1)?[0]};
        let end=at+usize::from(!flags);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let control=if sae{VectorFpControl::Sae}else{VectorFpControl::Default};
        if flags{return Ok((end,Op::VectorFpCompareFlags{unordered:opcode==0x2e,lane_bits,source1:reg|(((!p0>>4)&1)<<4),source2,control}));}
        if compare{
            if imm>31{return Err(Local::Unsupported);}
            return Ok((end,Op::VectorFpCompare{scalar,width,lane_bits,destination:reg,source1:v,source2,predicate:imm,mask,broadcast:bc,control}));
        }
        return Ok((end,Op::VectorFpClass{scalar,width,lane_bits,destination:reg,source2,classes:imm,mask,broadcast:bc}));
    }
    // FP32/64 immediate-controlled reduction, rounding and correction.
    // FIXUP reads the old destination even apart from merge masking.
    let reduction=if map==3&&p1&3==1{
        match (opcode,p1>>7){
            (0x56|0x57,_)=>Some((VectorReductionKind::Reduce,opcode==0x57,CpuFeature::Avx512Dq)),
            (0x08,0)|(0x09,1)=>Some((VectorReductionKind::RoundScale,false,CpuFeature::Avx512F)),
            (0x0a,0)|(0x0b,1)=>Some((VectorReductionKind::RoundScale,true,CpuFeature::Avx512F)),
            (0x54|0x55,_)=>Some((VectorReductionKind::Fixup,opcode==0x55,CpuFeature::Avx512F)),
            _=>None
        }
    }else{None};
    if let Some((kind,scalar,feature))=reduction{
        let reads_destination=kind==VectorReductionKind::Fixup;
        let three=scalar||reads_destination;
        if !three&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let ll=(p2>>5)&3;
        let sae=broadcast&&register;
        let bc=broadcast&&!register;
        if (scalar&&bc)||(sae&&ll!=0){return Err(Local::Unsupported);}
        let control=if sae{VectorFpControl::Sae}else{VectorFpControl::Default};
        let (width,tuple)=if scalar{
            if ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if sae{(VectorWidth::Bits512,64)}else{
            match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
        };
        let lane_bits=32u8<<(p1>>7);
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=take(b,at,1)?[0];let end=at+1;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorReduction{kind,scalar,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if three{Some(v)}else{None},source2,reads_destination,immediate,mask,broadcast:bc,control,feature}));
    }
    // FP32/FP64 decomposition and scaling. Canonical EVEX64 subset.
    // Mantissa preserves a canonical low-nibble imm8; aliases excluded.
    let decompose=match (map,opcode,p1&3){
        (2,0x42|0x43,1)=>Some(VectorDecomposeKind::GetExponent),
        (3,0x26|0x27,1)=>Some(VectorDecomposeKind::GetMantissa),
        (2,0x2c|0x2d,1)=>Some(VectorDecomposeKind::Scale),
        _=>None
    };
    if let Some(kind)=decompose{
        let scalar=opcode&1!=0;
        let three=scalar||kind==VectorDecomposeKind::Scale;
        if !three&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let ll=(p2>>5)&3;
        let controlled=broadcast&&register;
        let bc=broadcast&&!register;
        if scalar&&bc{return Err(Local::Unsupported);}
        let control=if controlled{
            if kind==VectorDecomposeKind::Scale{
                match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}
            }else{
                if ll!=0{return Err(Local::Unsupported);}
                VectorFpControl::Sae
            }
        }else{VectorFpControl::Default};
        let (width,tuple)=if scalar{
            if !controlled&&ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if controlled{(VectorWidth::Bits512,64)}else{
            match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
        };
        let lane_bits=32u8<<(p1>>7);
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if kind==VectorDecomposeKind::GetMantissa{
            let imm=take(b,at,1)?[0];
            if imm>15{return Err(Local::Unsupported);}Some(imm)
        }else{None};
        let end=at+usize::from(immediate.is_some());
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorDecompose{kind,scalar,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if three{Some(v)}else{None},source2,immediate,mask,broadcast:bc,control}));
    }
    // AVX512F roots and 14-bit approximate reciprocal families.
    // Packed roots reserve vvvv; scalar roots use it for upper lanes.
    // Preserve existing packed 512-bit non-broadcast VSQRT Op shape.
    let root=match (map,opcode,p1&3,p1>>7){
        (1,0x51,0,0)|(1,0x51,1,1)=>Some((VectorRootKind::SquareRoot,false)),
        (1,0x51,2,0)|(1,0x51,3,1)=>Some((VectorRootKind::SquareRoot,true)),
        (2,0x4c,1,_)=>Some((VectorRootKind::Reciprocal14,false)),
        (2,0x4d,1,_)=>Some((VectorRootKind::Reciprocal14,true)),
        (2,0x4e,1,_)=>Some((VectorRootKind::ReciprocalRoot14,false)),
        (2,0x4f,1,_)=>Some((VectorRootKind::ReciprocalRoot14,true)),
        _=>None
    };
    if let Some((kind,scalar))=root{
        let ll=(p2>>5)&3;
        let sqrt=kind==VectorRootKind::SquareRoot;
        if !(sqrt&&!scalar&&!broadcast&&ll==2){
            if !scalar&&v!=0{return Err(Local::Unsupported);}
            let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
            let controlled=broadcast&&register;
            let bc=broadcast&&!register;
            if controlled&&!sqrt||scalar&&bc{return Err(Local::Unsupported);}
            let control=if controlled{match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}}else{VectorFpControl::Default};
            let (width,tuple)=if scalar{
                if !controlled&&ll!=0{return Err(Local::Unsupported);}
                (VectorWidth::Bits128,16)
            }else if controlled{(VectorWidth::Bits512,64)}else{
                match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}
            };
            let lane_bits=32u8<<(p1>>7);
            let rex=0x40|((!p0>>5)&7);
            let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
            let source2=match finish_rip(mode,pc,end,rm){
                Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
                Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
                _=>return Err(Local::Unsupported)
            };
            return Ok((end,Op::VectorRoot{kind,scalar,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if scalar{Some(v)}else{None},source2,mask,broadcast:bc,control}));
        }
    }
    // Complete narrow integer arithmetic, narrow FP broadcast, and
    // AVX512F packed FP embedded rounding/SAE (canonical 512-bit).
    let ll=(p2>>5)&3;
    let arithmetic=if map==1{
        match (opcode,p1&3,p1>>7){
            (0xfe,1,0)|(0xd4,1,1) if ll!=2=>Some(VectorArithmeticKind::Integer(PackedKind::Add)),
            (0xfa,1,0)|(0xfb,1,1) if ll!=2=>Some(VectorArithmeticKind::Integer(PackedKind::Sub)),
            (0x58|0x59|0x5c..=0x5f,0,0)|(0x58|0x59|0x5c..=0x5f,1,1) if broadcast=>Some(VectorArithmeticKind::Float(sse_kind(opcode).ok_or(Local::Unsupported)?)),
            _=>None
        }
    }else{None};
    if let Some(kind)=arithmetic{
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let floating=matches!(kind,VectorArithmeticKind::Float(_));
        if !floating&&broadcast&&register{return Err(Local::Unsupported);}
        // Preserve the existing EVEX512 memory-broadcast public contract.
        if !(floating&&!register&&ll==2){
            let controlled=floating&&broadcast&&register;
            let control=if controlled{
                if matches!(opcode,0x5d|0x5f){
                    if ll!=0{return Err(Local::Unsupported);}
                    VectorFpControl::Sae
                }else{match ll{0=>VectorFpControl::NearestSae,1=>VectorFpControl::DownSae,2=>VectorFpControl::UpSae,_=>VectorFpControl::ZeroSae}}
            }else{VectorFpControl::Default};
            let (width,tuple)=if controlled{(VectorWidth::Bits512,64)}else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
            let bc=broadcast&&!register;
            let lane_bits=32u8<<(p1>>7);
            let rex=0x40|((!p0>>5)&7);
            let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
            let source2=match finish_rip(mode,pc,end,rm){
                Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
                Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if bc{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
                _=>return Err(Local::Unsupported)
            };
            return Ok((end,Op::VectorArithmetic{kind,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,broadcast:bc,control}));
        }
    }
    // Complete narrow integer logic and floating memory broadcasts.
    // Preserve existing EvexInteger (512-bit) and EvexExtension (FP full
    // tuples) public operation shapes for previously supported encodings.
    let logical=if map==1{
        match (opcode,p1&3,p1>>7){
            (0xdb|0xdf|0xeb|0xef,1,_) if (p2>>5)&3!=2=>Some((false,CpuFeature::Avx512F)),
            (0x54..=0x57,0,0)|(0x54..=0x57,1,1) if broadcast=>Some((true,CpuFeature::Avx512Dq)),
            _=>None
        }
    }else{None};
    if let Some((floating,feature))=logical{
        let kind=match opcode{0xdb|0x54=>PackedKind::And,0xdf|0x55=>PackedKind::AndNot,0xeb|0x56=>PackedKind::Or,_=>PackedKind::Xor};
        let lane_bits=32u8<<(p1>>7);
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorLogical{kind,floating,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,broadcast,feature}));
    }
    // EVEX mask-controlled selection, not ordinary destination merging.
    // D/Q and PS/PD allow memory scalar broadcast; B/W use full tuples.
    if map==2&&p1&3==1&&matches!(opcode,0x64..=0x66){
        let w=p1>>7;
        let lane_bits=if opcode==0x66{8u8<<w}else{32u8<<w};
        let feature=if opcode==0x66{CpuFeature::Avx512Bw}else{CpuFeature::Avx512F};
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&(lane_bits<32||raw>>6==3){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let control=if k==0{BlendControl::AllSecond}else{BlendControl::Select{register:k,zero_unselected:zero}};
        return Ok((end,Op::VectorBlend{floating:opcode==0x65,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,control,broadcast,feature}));
    }
    // EVEX scalar and block broadcasts. The source tuple is independent
    // of destination VL. B/W broadcasts retain their earlier public shapes.
    let bc=match (map,opcode,p1&3,p1>>7){
        (2,0x18,1,0)=>Some((true,32,32,0,false,false,CpuFeature::Avx512F)),
        (2,0x19,1,1)=>Some((true,64,64,1,false,false,CpuFeature::Avx512F)),
        (2,0x19,1,0)=>Some((true,32,64,1,false,false,CpuFeature::Avx512Dq)),
        (2,0x1a,1,0)=>Some((true,32,128,1,true,false,CpuFeature::Avx512F)),
        (2,0x1a,1,1)=>Some((true,64,128,1,true,false,CpuFeature::Avx512Dq)),
        (2,0x1b,1,0)=>Some((true,32,256,2,true,false,CpuFeature::Avx512Dq)),
        (2,0x1b,1,1)=>Some((true,64,256,2,true,false,CpuFeature::Avx512F)),
        (2,0x58,1,0)=>Some((false,32,32,0,false,false,CpuFeature::Avx512F)),
        (2,0x59,1,1)=>Some((false,64,64,0,false,false,CpuFeature::Avx512F)),
        (2,0x59,1,0)=>Some((false,32,64,0,false,false,CpuFeature::Avx512Dq)),
        (2,0x5a,1,0)=>Some((false,32,128,1,true,false,CpuFeature::Avx512F)),
        (2,0x5a,1,1)=>Some((false,64,128,1,true,false,CpuFeature::Avx512Dq)),
        (2,0x5b,1,0)=>Some((false,32,256,2,true,false,CpuFeature::Avx512Dq)),
        (2,0x5b,1,1)=>Some((false,64,256,2,true,false,CpuFeature::Avx512F)),
        (2,0x7c,1,0)=>Some((false,32,32,0,false,true,CpuFeature::Avx512F)),
        (2,0x7c,1,1)=>Some((false,64,64,0,false,true,CpuFeature::Avx512F)),
        _=>None
    };
    if let Some((floating,lane_bits,block_bits,min_ll,memory_only,gpr,feature))=bc{
        let ll=(p2>>5)&3;
        if broadcast||v!=0||ll<min_ll||ll==3{return Err(Local::Unsupported);}
        let width=match ll{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,_=>VectorWidth::Bits512};
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        if memory_only&&register||gpr&&(!register||p0&0x40==0){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source=match finish_rip(mode,pc,end,rm){
            Operand::Register(r) if gpr=>BroadcastSource::Gpr(r),
            Operand::Register(r)=>BroadcastSource::Vector(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=i64::from(block_bits/8);}BroadcastSource::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorBroadcast{floating,width,lane_bits,block_bits,destination:reg|(((!p0>>4)&1)<<4),source,mask,feature}));
    }
    // Integer and floating block transfer share width, operand order,
    // immediate, mask and tuple rules. Preserve the instruction family.
    if map==3&&p1&3==1&&matches!(opcode,0x18..=0x1b|0x38..=0x3b){
        let extract=opcode&1!=0;
        let large=opcode&2!=0;
        if broadcast||extract&&v!=0{return Err(Local::Unsupported);}
        let width=match (p2>>5)&3{1 if !large=>VectorWidth::Bits256,2=>VectorWidth::Bits512,_=>return Err(Local::Unsupported)};
        let block_width=if large{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let lane_bits=32u8<<(p1>>7);
        let feature=if large==(lane_bits==64){CpuFeature::Avx512F}else{CpuFeature::Avx512Dq};
        let at=i+5;let raw=take(b,at,1)?[0];
        if extract&&raw>>6!=3&&zero{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=take(b,at,1)?[0];let end=at+1;
        let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
        let rm=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if large{32}else{16};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let (destination,source2)=if extract{(rm,reg)}else{(reg,rm)};
        let source1=if extract{None}else{Some(v)};
        let op=if opcode&0x20==0{Op::VectorFloatBlockTransfer{extract,width,block_width,lane_bits,destination,source1,source2,immediate,mask,feature}}else{Op::VectorBlockTransfer{extract,width,block_width,lane_bits,destination,source1,source2,immediate,mask,feature}};
        return Ok((end,op));
    }
    // AVX512F D/Q permutation, immediate lane/block shuffle and align.
    // VPERMD/Q and block shuffle lack 128-bit forms. Unary immediate
    // forms reserve vvvv. All selected memory forms permit scalar broadcast.
    let organize=match (map,opcode,p1&3,p1>>7){
        (2,0x36,1,_)=>Some((WideOrganizeKind::Permute,false,false,true)),
        (3,0x00,1,1)=>Some((WideOrganizeKind::PermuteImmediate,true,true,true)),
        (2,0x76,1,_)=>Some((WideOrganizeKind::PermuteIndexDestination,false,false,false)),
        (2,0x7e,1,_)=>Some((WideOrganizeKind::PermuteTableDestination,false,false,false)),
        (1,0x70,1,0)=>Some((WideOrganizeKind::ShuffleDwords,true,true,false)),
        (3,0x43,1,_)=>Some((WideOrganizeKind::ShuffleBlocks128,false,true,true)),
        (3,0x03,1,_)=>Some((WideOrganizeKind::Align,false,true,false)),
        _=>None
    };
    if let Some((kind,unary,has_immediate,wide_only))=organize{
        if unary&&v!=0{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0 if !wide_only=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let lane_bits=32u8<<(p1>>7);
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if has_immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(has_immediate);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::WideOrganize{kind,width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if unary{None}else{Some(v)},source2,immediate,mask,broadcast}));
    }
    // AVX512F D/Q shifts: immediate group, uniform XMM/m128 count,
    // or per-element count. Scalar broadcast is allowed except uniform.
    let wbit=p1>>7;
    let shift_group=map==1&&p1&3==1&&matches!(opcode,0x72|0x73);
    let wide_shift=if shift_group{
        let raw=take(b,i+5,1)?[0];
        match (opcode,(raw>>3)&7,wbit){
            (0x72,6,0)|(0x73,6,1)=>Some((BwShiftKind::Left,BwShiftCount::Immediate(0))),
            (0x72,2,0)|(0x73,2,1)=>Some((BwShiftKind::RightLogical,BwShiftCount::Immediate(0))),
            (0x72,4,_)=>Some((BwShiftKind::RightArithmetic,BwShiftCount::Immediate(0))),
            _=>None
        }
    }else{match (map,opcode,p1&3,wbit){
        (1,0xf2,1,0)|(1,0xf3,1,1)=>Some((BwShiftKind::Left,BwShiftCount::Uniform)),
        (1,0xd2,1,0)|(1,0xd3,1,1)=>Some((BwShiftKind::RightLogical,BwShiftCount::Uniform)),
        (1,0xe2,1,_)=>Some((BwShiftKind::RightArithmetic,BwShiftCount::Uniform)),
        (2,0x47,1,_)=>Some((BwShiftKind::Left,BwShiftCount::PerLane)),
        (2,0x45,1,_)=>Some((BwShiftKind::RightLogical,BwShiftCount::PerLane)),
        (2,0x46,1,_)=>Some((BwShiftKind::RightArithmetic,BwShiftCount::PerLane)),
        _=>None
    }};
    if let Some((kind,mut count))=wide_shift{
        let group=matches!(count,BwShiftCount::Immediate(_));
        let uniform=count==BwShiftCount::Uniform;
        if group&&p0&0x90!=0x90||uniform&&broadcast{return Err(Local::Unsupported);}
        let lane_bits=32u8<<wbit;
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        if group{count=BwShiftCount::Immediate(take(b,at,1)?[0]);}
        let end=at+usize::from(group);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if uniform{16}else if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::WideShift{kind,count,width,lane_bits,source2_width:if uniform{VectorWidth::Bits128}else{width},destination:if group{v}else{reg|(((!p0>>4)&1)<<4)},source1:if group{None}else{Some(v)},source2,mask,broadcast}));
    }
    // AVX512F absolute D/Q and rotate. Immediate rotate is group
    // 0F72 /0 or /1, destination in EVEX.vvvv; variable uses ModRM.reg.
    let wide_abs=map==2&&p1&3==1&&matches!((opcode,p1>>7),(0x1e,0)|(0x1f,1));
    let rotate_var=map==2&&p1&3==1&&matches!(opcode,0x14|0x15);
    let rotate_imm=map==1&&p1&3==1&&opcode==0x72;
    if wide_abs||rotate_var||rotate_imm{
        let at=i+5;let raw=take(b,at,1)?[0];
        let group=(raw>>3)&7;
        // Other 0F72 group operations are not rotate instructions.
        if !rotate_imm||group<=1{
            if wide_abs&&v!=0||rotate_imm&&p0&0x90!=0x90||broadcast&&raw>>6==3{return Err(Local::Unsupported);}
            let lane_bits=32u8<<(p1>>7);
            let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
            let rex=0x40|((!p0>>5)&7);
            let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
            let immediate=if rotate_imm{Some(take(b,at,1)?[0])}else{None};
            let end=at+usize::from(rotate_imm);
            let source=match finish_rip(mode,pc,end,rm){
                Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
                Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
                _=>return Err(Local::Unsupported)
            };
            let destination=if rotate_imm{v}else{reg|(((!p0>>4)&1)<<4)};
            if wide_abs{return Ok((end,Op::WideAbsolute{width,lane_bits,destination,source,mask,broadcast}));}
            return Ok((end,Op::VectorRotate{left:if rotate_imm{group==1}else{opcode==0x15},width,lane_bits,destination,source1:if rotate_var{Some(v)}else{None},source2:source,immediate,mask,broadcast}));
        }
    }
    // AVX512F D/Q comparisons write K0..K7, with optional merge mask.
    // The selected immediate policy accepts canonical predicates 0..7.
    let wide_compare=match (map,opcode,p1&3,p1>>7){
        (3,0x1e|0x1f,1,w)=>Some((32u8<<w,None)),
        (1,0x76,1,0)=>Some((32,Some(BwCompareKind::Equal))),
        (2,0x29,1,1)=>Some((64,Some(BwCompareKind::Equal))),
        (1,0x66,1,0)=>Some((32,Some(BwCompareKind::GreaterSigned))),
        (2,0x37,1,1)=>Some((64,Some(BwCompareKind::GreaterSigned))),
        _=>None
    };
    if let Some((lane_bits,fixed))=wide_compare{
        if zero||p0&0x90!=0x90{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let (end,kind)=if let Some(kind)=fixed{(at,kind)}else{
            let predicate=take(b,at,1)?[0];
            if predicate>7{return Err(Local::Unsupported);}
            (at+1,BwCompareKind::Predicate{signed:opcode==0x1f,predicate})
        };
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::WideCompare{kind,width,lane_bits,destination:reg,source1:v,source2,mask,broadcast}));
    }
    // F/DQ integer multiplication and extrema. Widening multiplication
    // selects even dwords and produces qwords; its broadcast tuple is m64.
    let wide_arithmetic=match (map,opcode,p1&3,p1>>7){
        (2,0x40,1,w)=>Some((WideArithmeticKind::MultiplyLow,32u8<<w,32u8<<w,if w==0{CpuFeature::Avx512F}else{CpuFeature::Avx512Dq})),
        (2,0x28,1,1)=>Some((WideArithmeticKind::MultiplyEvenDwords{signed:true},32,64,CpuFeature::Avx512F)),
        (1,0xf4,1,1)=>Some((WideArithmeticKind::MultiplyEvenDwords{signed:false},32,64,CpuFeature::Avx512F)),
        (2,0x39|0x3b|0x3d|0x3f,1,w)=>Some((WideArithmeticKind::Extremum{maximum:opcode>=0x3d,signed:matches!(opcode,0x39|0x3d)},32u8<<w,32u8<<w,CpuFeature::Avx512F)),
        _=>None
    };
    if let Some((kind,input_bits,output_bits,feature))=wide_arithmetic{
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(output_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::WideArithmetic{kind,width,input_bits,output_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,broadcast,feature}));
    }
    // VP2INTERSECT writes an even/odd pair of K registers.
    // Preserve the encoded destination; the low bit is architecturally ignored.
    if map==2&&opcode==0x68&&p1&3==3{
        if mask!=WriteMask::None||p0&0x90!=0x90{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let lane_bits=32u8<<(p1>>7);
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let base=reg&!1;
        return Ok((end,Op::VectorIntersection{width,lane_bits,encoded_destination:reg,destination_pair:[base,base+1],source1:v,source2,broadcast}));
    }
    // BITALG bit selection to K registers; CD conflict/LZCNT;
    // F ternary logic reads old destination and preserves the imm8 truth table.
    let bitshuffle=map==2&&opcode==0x8f&&p1&3==1&&p1>>7==0;
    let conflict=map==2&&matches!(opcode,0x44|0xc4)&&p1&3==1;
    let ternary=map==3&&opcode==0x25&&p1&3==1;
    if bitshuffle||conflict||ternary{
        if bitshuffle&&(broadcast||zero||p0&0x90!=0x90)||conflict&&v!=0{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let lane_bits=32u8<<(p1>>7);
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let control=if ternary{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(ternary);
        let source=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let destination=reg|(((!p0>>4)&1)<<4);
        if bitshuffle{return Ok((end,Op::VectorBitShuffleMask{width,destination,source1:v,source2:source,mask}));}
        if conflict{return Ok((end,Op::VectorConflict{leading_zeros:opcode==0x44,width,lane_bits,destination,source,mask,broadcast}));}
        if let Some(control)=control{return Ok((end,Op::VectorTernaryLogic{width,lane_bits,destination,source1:v,source2:source,control,mask,broadcast}));}
        return Err(Local::Unsupported);
    }
    // VBMI2 double shifts D/Q and BITALG / VPOPCNTDQ population count.
    // Population is unary; D/Q forms permit scalar broadcast, B/W do not.
    let wide_shift=matches!(map,2|3)&&matches!(opcode,0x71|0x73)&&p1&3==1;
    let population=map==2&&matches!(opcode,0x54|0x55)&&p1&3==1;
    if wide_shift||population{
        let lane_bits=if population&&opcode==0x54{8u8<<(p1>>7)}else{32u8<<(p1>>7)};
        if population&&v!=0||broadcast&&lane_bits<32{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if wide_shift&&map==3{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate.is_some());
        let source=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let destination=reg|(((!p0>>4)&1)<<4);
        if population{
            let feature=if lane_bits<32{CpuFeature::Avx512BitAlg}else{CpuFeature::Avx512Vpopcntdq};
            return Ok((end,Op::VectorPopulation{width,lane_bits,destination,source,mask,broadcast,feature}));
        }
        return Ok((end,Op::DoubleWideShift{left:opcode==0x71,width,lane_bits,destination,source1:v,source2:source,immediate,mask,broadcast}));
    }
    // VBMI2 compact/expand: element tuple, reversed compress operands,
    // register zeroing allowed; memory compression only merge/no mask.
    if map==2&&p1&3==1&&matches!(opcode,0x62|0x63){
        if broadcast||v!=0{return Err(Local::Unsupported);}
        let width=match (p2>>5)&3{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,2=>VectorWidth::Bits512,_=>return Err(Local::Unsupported)};
        let lane_bits=8u8<<(p1>>7);
        let compress=opcode==0x63;
        let at=i+5;let raw=take(b,at,1)?[0];
        if compress&&raw>>6!=3&&zero{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
        let rm=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=i64::from(lane_bits/8);}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let (destination,source)=if compress{(rm,reg)}else{(reg,rm)};
        return Ok((end,Op::VectorCompact{compress,width,lane_bits,destination,source,mask}));
    }
    // VBMI2 double shifts of words: map3 immediate, map2 variable.
    // Variable form also reads the old destination; no scalar broadcast.
    if matches!(map,2|3)&&matches!(opcode,0x70|0x72)&&p1&3==1&&p1>>7==1{
        if broadcast{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if map==3{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate.is_some());
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::DoubleWordShift{left:opcode==0x70,width,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,immediate,mask}));
    }
    // BW lane-local shuffle and byte broadcast; VBMI full-vector byte
    // permutations and per-qword multishift. Only multishift has m64 broadcast.
    let byte=match (map,opcode,p1&3,p1>>7){
        (2,0x00,1,0)=>Some((ByteOrganizeKind::ShuffleLane,CpuFeature::Avx512Bw)),
        (2,0x78|0x7a,1,0)=>Some((ByteOrganizeKind::Broadcast,CpuFeature::Avx512Bw)),
        (2,0x8d,1,0)=>Some((ByteOrganizeKind::Permute,CpuFeature::Avx512Vbmi)),
        (2,0x75,1,0)=>Some((ByteOrganizeKind::PermuteIndexDestination,CpuFeature::Avx512Vbmi)),
        (2,0x7d,1,0)=>Some((ByteOrganizeKind::PermuteTableDestination,CpuFeature::Avx512Vbmi)),
        (2,0x83,1,1)=>Some((ByteOrganizeKind::MultiShift,CpuFeature::Avx512Vbmi)),
        _=>None
    };
    if let Some((kind,feature))=byte{
        let unary=kind==ByteOrganizeKind::Broadcast;
        if unary&&v!=0||broadcast&&kind!=ByteOrganizeKind::MultiShift{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let gpr=opcode==0x7a;
        if broadcast&&raw>>6==3||gpr&&(raw>>6!=3||p0&0x40==0){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        if gpr{
            if let Operand::Register(source)=rm{return Ok((end,Op::ByteBroadcastGpr{width,destination,source,mask}));}
            return Err(Local::Unsupported);
        }
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if unary{1}else if broadcast{8}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ByteOrganize{kind,width,destination,source1:if unary{None}else{Some(v)},source2,mask,broadcast,feature}));
    }
    // EVEX vector-to-mask sign-bit extraction and mask-to-vector expansion.
    // B/W conversions require BW, D/Q conversions DQ; writemasks reserved.
    if map==2&&p1&3==2&&matches!(opcode,0x28|0x29|0x38|0x39){
        let to_mask=opcode&1!=0;
        if v!=0||broadcast||mask!=WriteMask::None||to_mask&&p0&0x90!=0x90||!to_mask&&p0&0x60!=0x60{return Err(Local::Unsupported);}
        let width=match (p2>>5)&3{0=>VectorWidth::Bits128,1=>VectorWidth::Bits256,2=>VectorWidth::Bits512,_=>return Err(Local::Unsupported)};
        let raw=take(b,i+5,1)?[0];
        if raw>>6!=3{return Err(Local::Unsupported);}
        let reg=((raw>>3)&7)|(((!p0>>7)&1)<<3)|(((!p0>>4)&1)<<4);
        let rm=(raw&7)|(((!p0>>5)&1)<<3)|(((!p0>>6)&1)<<4);
        let (vector,k)=if to_mask{(rm,reg)}else{(reg,rm)};
        let lane_bits=(if opcode&0x10==0{8}else{32})<<(p1>>7);
        let feature=if lane_bits<32{CpuFeature::Avx512Bw}else{CpuFeature::Avx512Dq};
        return Ok((i+6,Op::VectorMaskConvert{to_mask,width,lane_bits,vector,k,feature}));
    }
    // VPTESTM sets bits for nonzero AND; VPTESTNM for zero AND.
    // Both write K0..K7; only D/Q forms allow scalar memory broadcast.
    if map==2&&matches!(opcode,0x26|0x27)&&matches!(p1&3,1|2){
        if zero||p0&0x90!=0x90{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let raw=take(b,i+5,1)?[0];
        let lane_bits=(if opcode==0x26{8}else{32})<<(p1>>7);
        if broadcast&&(lane_bits<32||raw>>6==3){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,i+5,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{i64::from(lane_bits/8)}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let feature=if lane_bits<32{CpuFeature::Avx512Bw}else{CpuFeature::Avx512F};
        return Ok((end,Op::VectorMaskTest{negated:p1&3==2,width,lane_bits,destination:reg,source1:v,source2,mask,broadcast,feature}));
    }
    // AVX512BW absolute, average, multiply/add and SAD.
    // SAD produces one 64-bit field per eight unsigned input bytes;
    // it has no writemask. All selected forms use a full vector tuple.
    let aggregate=match (map,opcode,p1&3,p1>>7){
        (2,0x1c,1,0)=>Some((BwAggregateKind::AbsoluteSigned,8,8)),
        (2,0x1d,1,0)=>Some((BwAggregateKind::AbsoluteSigned,16,16)),
        (1,0xe0,1,0)=>Some((BwAggregateKind::AverageUnsignedRounded,8,8)),
        (1,0xe3,1,0)=>Some((BwAggregateKind::AverageUnsignedRounded,16,16)),
        (1,0xf5,1,0)=>Some((BwAggregateKind::MultiplyAddSigned,16,32)),
        (2,0x04,1,0)=>Some((BwAggregateKind::MultiplyAddUnsignedSignedSaturating,8,16)),
        (2,0x0b,1,0)=>Some((BwAggregateKind::MultiplyHighRoundedSigned,16,16)),
        (1,0xf6,1,0)=>Some((BwAggregateKind::SumAbsoluteDifferencesUnsigned,8,64)),
        _=>None
    };
    if let Some((kind,input_bits,output_bits))=aggregate{
        let unary=kind==BwAggregateKind::AbsoluteSigned;
        if broadcast||unary&&v!=0||kind==BwAggregateKind::SumAbsoluteDifferencesUnsigned&&mask!=WriteMask::None{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::BwAggregate{kind,width,input_bits,output_bits,destination:reg|(((!p0>>4)&1)<<4),source1:if unary{None}else{Some(v)},source2,mask}));
    }
    // AVX512BW widening byte to word and narrowing word to byte.
    // Narrow unsigned saturation interprets the input as unsigned (not PACKUS).
    let bwconvert=match (map,opcode,p1&3,p1>>7){
        (2,0x20,1,0)=>Some(BwConvertKind::WidenSigned),
        (2,0x30,1,0)=>Some(BwConvertKind::WidenUnsigned),
        (2,0x30,2,0)=>Some(BwConvertKind::NarrowTruncate),
        (2,0x20,2,0)=>Some(BwConvertKind::NarrowSignedSaturating),
        (2,0x10,2,0)=>Some(BwConvertKind::NarrowUnsignedSaturating),
        _=>None
    };
    if let Some(kind)=bwconvert{
        if broadcast||v!=0{return Err(Local::Unsupported);}
        let narrow=matches!(kind,BwConvertKind::NarrowTruncate|BwConvertKind::NarrowSignedSaturating|BwConvertKind::NarrowUnsignedSaturating);
        let (width,short_width,tuple)=match (p2>>5)&3{
            0=>(VectorWidth::Bits128,VectorWidth::Bits128,8),
            1=>(VectorWidth::Bits256,VectorWidth::Bits128,16),
            2=>(VectorWidth::Bits512,VectorWidth::Bits256,32),
            _=>return Err(Local::Unsupported)
        };
        let at=i+5;let raw=take(b,at,1)?[0];
        if narrow&&raw>>6!=3&&zero{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
        let rm=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let (destination,source,destination_width,source_width)=if narrow{(rm,reg,short_width,width)}else{(reg,rm,width,short_width)};
        return Ok((end,Op::BwConvert{kind,width,destination_width,source_width,destination,source,mask}));
    }
    // AVX512BW packing and interleaving, 128-bit lane-local organization.
    // Only dword-to-word packs support m32 broadcast (not register SAE/ER).
    let pack=match (map,opcode,p1&3,p1>>7){
        (1,0x63,1,0)=>Some((BwPackKind::PackSaturating{signed_output:true},16,8)),
        (1,0x67,1,0)=>Some((BwPackKind::PackSaturating{signed_output:false},16,8)),
        (1,0x6b,1,0)=>Some((BwPackKind::PackSaturating{signed_output:true},32,16)),
        (2,0x2b,1,0)=>Some((BwPackKind::PackSaturating{signed_output:false},32,16)),
        (1,0x60,1,0)=>Some((BwPackKind::Unpack{high:false},8,8)),
        (1,0x68,1,0)=>Some((BwPackKind::Unpack{high:true},8,8)),
        (1,0x61,1,0)=>Some((BwPackKind::Unpack{high:false},16,16)),
        (1,0x69,1,0)=>Some((BwPackKind::Unpack{high:true},16,16)),
        _=>None
    };
    if let Some((kind,input_bits,output_bits))=pack{
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&(input_bits!=32||raw>>6==3){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{4}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::BwPack{kind,width,input_bits,output_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,broadcast}));
    }
    // AVX512BW word shifts and byte-lane alignment.
    let group=map==1&&matches!(opcode,0x71|0x73)&&p1&3==1&&p1>>7==0;
    let shift=match (map,opcode,p1&3,p1>>7){
        (1,0xf1,1,0)=>Some((BwShiftKind::Left,BwShiftCount::Uniform)),
        (1,0xd1,1,0)=>Some((BwShiftKind::RightLogical,BwShiftCount::Uniform)),
        (1,0xe1,1,0)=>Some((BwShiftKind::RightArithmetic,BwShiftCount::Uniform)),
        (2,0x12,1,1)=>Some((BwShiftKind::Left,BwShiftCount::PerLane)),
        (2,0x10,1,1)=>Some((BwShiftKind::RightLogical,BwShiftCount::PerLane)),
        (2,0x11,1,1)=>Some((BwShiftKind::RightArithmetic,BwShiftCount::PerLane)),
        (3,0x0f,1,0)=>Some((BwShiftKind::AlignRight,BwShiftCount::Immediate(0))),
        _=>None
    };
    if group||shift.is_some(){
        if broadcast||group&&p0&0x90!=0x90{return Err(Local::Unsupported);}
        let (width,vector_bytes)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let (kind,mut count)=if group{
            let k=match (opcode,(raw>>3)&7){
                (0x71,6)=>BwShiftKind::Left,(0x71,2)=>BwShiftKind::RightLogical,(0x71,4)=>BwShiftKind::RightArithmetic,
                (0x73,7)=>BwShiftKind::ByteLeft,(0x73,3)=>BwShiftKind::ByteRight,
                _=>return Err(Local::Unsupported)
            };
            if opcode==0x73&&mask!=WriteMask::None{return Err(Local::Unsupported);}
            (k,BwShiftCount::Immediate(0))
        }else{shift.ok_or(Local::Unsupported)?};
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=matches!(count,BwShiftCount::Immediate(_));
        if immediate{count=BwShiftCount::Immediate(take(b,at,1)?[0]);}
        let end=at+usize::from(immediate);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if count==BwShiftCount::Uniform{16}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::BwShift{kind,count,width,destination:if group{v}else{reg|(((!p0>>4)&1)<<4)},source1:if group{None}else{Some(v)},source2,mask}));
    }
    // AVX512BW extrema (map 1/2) and mask-producing comparisons (map 1/3).
    let extrema=match (map,opcode,p1&3,p1>>7){
        (2,0x38,1,0)=>Some((8,false,true)),
        (1,0xea,1,0)=>Some((16,false,true)),
        (1,0xda,1,0)=>Some((8,false,false)),
        (2,0x3a,1,0)=>Some((16,false,false)),
        (2,0x3c,1,0)=>Some((8,true,true)),
        (1,0xee,1,0)=>Some((16,true,true)),
        (1,0xde,1,0)=>Some((8,true,false)),
        (2,0x3e,1,0)=>Some((16,true,false)),
        _=>None
    };
    let compare=match (map,opcode,p1&3,p1>>7){
        (3,0x3e|0x3f,1,w)=>Some((if w==0{8}else{16},None)),
        (1,0x74|0x75,1,0)=>Some((if opcode==0x74{8}else{16},Some(BwCompareKind::Equal))),
        (1,0x64|0x65,1,0)=>Some((if opcode==0x64{8}else{16},Some(BwCompareKind::GreaterSigned))),
        _=>None
    };
    if extrema.is_some()||compare.is_some(){
        if broadcast||compare.is_some()&&(zero||p0&0x90!=0x90){return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=matches!(compare,Some((_,None)));
        let end=at+usize::from(immediate);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        if let Some((lane_bits,maximum,signed))=extrema{
            return Ok((end,Op::EvexExtension{kind:EvexExtensionKind::BwArithmetic(BwArithmeticKind::Extremum{maximum,signed}),width,lane_bits,destination:reg|(((!p0>>4)&1)<<4),source1:v,source2,mask,feature:CpuFeature::Avx512Bw}));
        }
        if let Some((lane_bits,fixed))=compare{
            let kind=if let Some(k)=fixed{k}else{
                let predicate=take(b,at,1)?[0];
                if predicate>7{return Err(Local::Unsupported);}
                BwCompareKind::Predicate{signed:opcode==0x3f,predicate}
            };
            return Ok((end,Op::BwCompare{kind,width,lane_bits,destination:reg,source1:v,source2,mask}));
        }
        return Err(Local::Unsupported);
    }
    // AVX512BW word organization. Permutes use full tuples; broadcast
    // reads one word. Destination-as-index/table is explicit in the kind.
    let word=match (map,opcode,p1&3,p1>>7){
        (2,0x8d,1,1)=>Some(WordOrganizeKind::Permute),
        (2,0x75,1,1)=>Some(WordOrganizeKind::PermuteIndexDestination),
        (2,0x7d,1,1)=>Some(WordOrganizeKind::PermuteTableDestination),
        (2,0x79|0x7b,1,0)=>Some(WordOrganizeKind::Broadcast),
        (1,0x70,2,0)=>Some(WordOrganizeKind::ShuffleHigh),
        (1,0x70,3,0)=>Some(WordOrganizeKind::ShuffleLow),
        _=>None
    };
    if let Some(kind)=word{
        let ternary=matches!(kind,WordOrganizeKind::Permute|WordOrganizeKind::PermuteIndexDestination|WordOrganizeKind::PermuteTableDestination);
        if broadcast||!ternary&&v!=0{return Err(Local::Unsupported);}
        let (width,tuple)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
        let at=i+5;let raw=take(b,at,1)?[0];
        let gpr=map==2&&opcode==0x7b;
        if gpr&&(raw>>6!=3||p0&0x40==0){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        if gpr{
            if let Operand::Register(source)=rm{return Ok((at,Op::WordBroadcastGpr{width,destination,source,mask}));}
            return Err(Local::Unsupported);
        }
        let immediate=if matches!(kind,WordOrganizeKind::ShuffleHigh|WordOrganizeKind::ShuffleLow){Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate.is_some());
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if kind==WordOrganizeKind::Broadcast{2}else{tuple};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::WordOrganize{kind,width,destination,source1:if ternary{Some(v)}else{None},source2,immediate,mask}));
    }
    // AVX512F versions of F16C conversions; no memory broadcast.
    if matches!((map,opcode),(2,0x13)|(3,0x1d)){
        if p1&3!=1||p1>>7!=0||v!=0{return Err(Local::Unsupported);}
        let to_half=opcode==0x1d;
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let ll=(p2>>5)&3;
        if broadcast&&(!register||ll!=0)||to_half&&!register&&zero{return Err(Local::Unsupported);}
        let (width,narrow_width,tuple)=if broadcast{(VectorWidth::Bits512,VectorWidth::Bits256,32)}else{match ll{
            0=>(VectorWidth::Bits128,VectorWidth::Bits128,8),
            1=>(VectorWidth::Bits256,VectorWidth::Bits128,16),
            2=>(VectorWidth::Bits512,VectorWidth::Bits256,32),
            _=>return Err(Local::Unsupported)
        }};
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if to_half{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(to_half);
        let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
        let rm=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=tuple;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let (destination,source,destination_width,source_width)=if to_half{(rm,reg,narrow_width,width)}else{(reg,rm,width,narrow_width)};
        return Ok((end,Op::LegacyHalfConvert{to_half,evex:true,width,destination_width,source_width,destination,source,immediate,mask,control:if broadcast{HalfControl::Sae}else{HalfControl::Default}}));
    }
    // MAP5 scalar half/word data movement, canonical LL0/W0.
    let move_half=map==5&&p1&3==2&&matches!(opcode,0x10|0x11)&&p1>>7==0;
    let move_word=map==5&&p1&3==1&&matches!(opcode,0x6e|0x7e)&&p1>>7==0;
    if move_half||move_word{
        if broadcast||(p2>>5)&3!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;
        let store=matches!(opcode,0x11|0x7e);
        if move_word{
            // No writemask, reserved vvvv/V', canonical X' for GPR r/m.
            if mask!=WriteMask::None||v!=0||register&&p0&0x40==0{return Err(Local::Unsupported);}
        }else if !register&&(v!=0||store&&zero){return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let xmm=reg|(((!p0>>4)&1)<<4);
        if move_word{
            let other=match rm{
                Operand::Register(r)=>ConversionOperand::Gpr(r),
                Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=2;}ConversionOperand::Memory(m)},
                _=>return Err(Local::Unsupported)
            };
            let xmm=ConversionOperand::Xmm(xmm);
            let (destination,source)=if store{(other,xmm)}else{(xmm,other)};
            return Ok((end,Op::MoveHalfWord{destination,source}));
        }
        let other=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=2;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let xmm=VectorOperand::Register(xmm);
        let (destination,source2)=if store{(other,xmm)}else{(xmm,other)};
        return Ok((end,Op::MoveHalf{destination,source1:if register{Some(v)}else{None},source2,mask}));
    }
    // MAP6 complex FP16 multiply / multiply-add, F3/F2 select conjugation.
    if map==6&&matches!(opcode,0x56|0x57|0xd6|0xd7)&&matches!(p1&3,2|3)&&p1>>7==0{
        let scalar=opcode&1!=0;
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let controlled=broadcast&&raw>>6==3;
        let bc=broadcast&&!controlled;
        if scalar&&bc{return Err(Local::Unsupported);}
        let (width,vector_bytes)=if scalar{
            if !controlled&&ll!=0{return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if controlled{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let control=if controlled{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}else{HalfControl::Default};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        if destination==v{return Err(Local::Unsupported);}
        let source2=match rm{
            Operand::Register(r)=>{
                let r=r|(((!p0>>6)&1)<<4);
                if destination==r{return Err(Local::Unsupported);}
                VectorOperand::Register(r)
            },
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{4}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ComplexHalf{accumulate:opcode&0x80==0,conjugate:p1&3==3,scalar,width,destination,source1:v,source2,mask,broadcast:bc,control}));
    }
    // MAP6 exponent, reciprocal, reciprocal square root and scaling;
    // MAP3 mantissa, reduce and roundscale carry a trailing imm8. Canonical W0/U1 only.
    let math=match (map,opcode,p1&3,p1>>7){
        (6,0x42|0x43,1,0)=>Some(HalfMathKind::GetExponent),
        (3,0x26|0x27,0,0)=>Some(HalfMathKind::GetMantissa),
        (3,0x56|0x57,0,0)=>Some(HalfMathKind::Reduce),
        (3,0x08|0x0a,0,0)=>Some(HalfMathKind::RoundScale),
        (6,0x4c|0x4d,1,0)=>Some(HalfMathKind::Reciprocal),
        (6,0x4e|0x4f,1,0)=>Some(HalfMathKind::ReciprocalSqrt),
        (6,0x2c|0x2d,1,0)=>Some(HalfMathKind::Scale),
        _=>None
    };
    if let Some(kind)=math{
        // RoundScale uses 08 (packed) / 0A (scalar), not an odd scalar opcode.
        let scalar=if kind==HalfMathKind::RoundScale{opcode==0x0a}else{opcode&1!=0};
        let three=scalar||kind==HalfMathKind::Scale;
        if !three&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let sae=broadcast&&raw>>6==3;
        let bc=broadcast&&!sae;
        if sae&&(!matches!(kind,HalfMathKind::GetExponent|HalfMathKind::GetMantissa|HalfMathKind::Scale|HalfMathKind::Reduce|HalfMathKind::RoundScale)||kind!=HalfMathKind::Scale&&ll!=0)||scalar&&bc{return Err(Local::Unsupported);}
        let (width,vector_bytes)=if scalar{
            if !sae&&ll!=0{return Err(Local::Unsupported);}(VectorWidth::Bits128,16)
        }else if sae{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=if matches!(kind,HalfMathKind::GetMantissa|HalfMathKind::Reduce|HalfMathKind::RoundScale){
            let imm=take(b,at,1)?[0];
            // Preserve all eight bits for reduction/roundscale, without interpreting them.
            if kind==HalfMathKind::GetMantissa&&imm>15{return Err(Local::Unsupported);}Some(imm)
        }else{None};
        let end=at+usize::from(immediate.is_some());
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{2}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let control=if !sae{HalfControl::Default}else if kind==HalfMathKind::Scale{
            match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}
        }else{HalfControl::Sae};
        return Ok((end,Op::HalfMath{kind,scalar,width,destination,source1:if three{Some(v)}else{None},source2,immediate,mask,broadcast:bc,control}));
    }
    // MAP3 comparison/classification and MAP5 scalar flag comparisons.
    let compare=map==3&&opcode==0xc2&&matches!(p1&3,0|2)&&p1>>7==0;
    let classify=map==3&&matches!(opcode,0x66|0x67)&&p1&3==0&&p1>>7==0;
    let flags=map==5&&matches!(opcode,0x2e|0x2f)&&p1&3==0&&p1>>7==0;
    if compare||classify||flags{
        if zero||flags&&mask!=WriteMask::None||!flags&&p0&0x90!=0x90||!compare&&v!=0{return Err(Local::Unsupported);}
        let scalar=flags||compare&&p1&3==2||classify&&opcode==0x67;
        let at=i+5;let raw=take(b,at,1)?[0];let register=raw>>6==3;let ll=(p2>>5)&3;
        let sae=broadcast&&register;
        let bc=broadcast&&!register;
        if sae&&(classify||ll!=0)||bc&&scalar{return Err(Local::Unsupported);}
        let (width,vector_bytes)=if scalar{
            if ll!=0{return Err(Local::Unsupported);}(VectorWidth::Bits128,16)
        }else if sae{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let imm=if flags{0}else{take(b,at,1)?[0]};
        let end=at+usize::from(!flags);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{2}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let control=if sae{HalfControl::Sae}else{HalfControl::Default};
        if flags{return Ok((end,Op::HalfCompareFlags{unordered:opcode==0x2e,source1:reg|(((!p0>>4)&1)<<4),source2,control}));}
        if compare{
            // Canonical predicates 0..31 only; ignored immediate aliases excluded.
            if imm>31{return Err(Local::Unsupported);}
            return Ok((end,Op::HalfCompare{scalar,width,destination:reg,source1:v,source2,predicate:imm,mask,broadcast:bc,control}));
        }
        return Ok((end,Op::HalfClass{scalar,width,destination:reg,source2,classes:imm,mask,broadcast:bc}));
    }
    // Scalar integer/half conversions, MAP5.F3.W0/W1. No writemask.
    let half_integer=if map==5&&p1&3==2{match opcode{
        0x2a=>Some((HalfIntegerKind::IntegerToHalf,true)),
        0x7b=>Some((HalfIntegerKind::IntegerToHalf,false)),
        0x2d=>Some((HalfIntegerKind::HalfToInteger,true)),
        0x79=>Some((HalfIntegerKind::HalfToInteger,false)),
        0x2c=>Some((HalfIntegerKind::HalfToIntegerTruncate,true)),
        0x78=>Some((HalfIntegerKind::HalfToIntegerTruncate,false)),
        _=>None
    }}else{None};
    if let Some((kind,signed))=half_integer{
        if mask!=WriteMask::None{return Err(Local::Unsupported);}
        let to_half=kind==HalfIntegerKind::IntegerToHalf;
        if !to_half&&(v!=0||p0&0x10==0){return Err(Local::Unsupported);}
        let width=if p1&0x80!=0{64}else{32};
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let register=raw>>6==3;
        // Canonical encoding excludes ignored X' on a GPR register source.
        if to_half&&register&&p0&0x40==0{return Err(Local::Unsupported);}
        let control=if broadcast{
            if !register{return Err(Local::Unsupported);}
            if kind==HalfIntegerKind::HalfToIntegerTruncate{
                if ll!=0{return Err(Local::Unsupported);}HalfControl::Sae
            }else{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}
        }else{if ll!=0{return Err(Local::Unsupported);}HalfControl::Default};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=if to_half{ConversionOperand::Xmm(reg|(((!p0>>4)&1)<<4))}else{ConversionOperand::Gpr(reg)};
        let source2=match rm{
            Operand::Register(r)=>if to_half{ConversionOperand::Gpr(r)}else{ConversionOperand::Xmm(r|(((!p0>>6)&1)<<4))},
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if to_half{i64::from(width)/8}else{2};}ConversionOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::HalfInteger{kind,signed,width,destination,source1:if to_half{Some(v)}else{None},source2,control}));
    }
    // Packed FP16 integer conversion: MAP5, W/pp are opcode specific.
    let packed_half_integer=if map==5{match (opcode,p1&3,p1>>7){
        (0x7d,2,0)=>Some((HalfIntegerKind::IntegerToHalf,true,16)),
        (0x7d,3,0)=>Some((HalfIntegerKind::IntegerToHalf,false,16)),
        (0x7d,1,0)=>Some((HalfIntegerKind::HalfToInteger,true,16)),
        (0x7d,0,0)=>Some((HalfIntegerKind::HalfToInteger,false,16)),
        (0x7c,1,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,true,16)),
        (0x7c,0,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,false,16)),
        (0x5b,0,0)=>Some((HalfIntegerKind::IntegerToHalf,true,32)),
        (0x7a,3,0)=>Some((HalfIntegerKind::IntegerToHalf,false,32)),
        (0x5b,1,0)=>Some((HalfIntegerKind::HalfToInteger,true,32)),
        (0x79,0,0)=>Some((HalfIntegerKind::HalfToInteger,false,32)),
        (0x5b,2,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,true,32)),
        (0x78,0,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,false,32)),
        (0x5b,0,1)=>Some((HalfIntegerKind::IntegerToHalf,true,64)),
        (0x7a,3,1)=>Some((HalfIntegerKind::IntegerToHalf,false,64)),
        (0x7b,1,0)=>Some((HalfIntegerKind::HalfToInteger,true,64)),
        (0x79,1,0)=>Some((HalfIntegerKind::HalfToInteger,false,64)),
        (0x7a,1,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,true,64)),
        (0x78,1,0)=>Some((HalfIntegerKind::HalfToIntegerTruncate,false,64)),
        _=>None
    }}else{None};
    if let Some((kind,signed,lane_bits))=packed_half_integer{
        if v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let controlled=broadcast&&raw>>6==3;
        let bc=broadcast&&!controlled;
        let control=if controlled{
            if kind==HalfIntegerKind::HalfToIntegerTruncate{
                if ll!=0{return Err(Local::Unsupported);}HalfControl::Sae
            }else{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}
        }else{HalfControl::Default};
        let (width,vector_bytes)=if controlled{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let half_width=if lane_bits==16{width}else if lane_bits==32&&width==VectorWidth::Bits512{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let to_half=kind==HalfIntegerKind::IntegerToHalf;
        let (destination_width,source_width)=if to_half{(half_width,width)}else{(width,half_width)};
        let scale=if to_half{if bc{i64::from(lane_bits)/8}else{vector_bytes}}
            else if bc{2}else{vector_bytes*16/i64::from(lane_bits)};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::PackedHalfInteger{kind,signed,lane_bits,width,destination_width,source_width,destination,source2,mask,broadcast:bc,control}));
    }
    // Scalar conversions preserve the upper lanes from source1.
    let scalar_convert=match (map,opcode,p1&3,p1>>7){
        (6,0x13,0,0)=>Some(HalfConvertKind::HalfToSingle),
        (5,0x1d,0,0)=>Some(HalfConvertKind::SingleToHalf),
        (5,0x5a,2,0)=>Some(HalfConvertKind::HalfToDouble),
        (5,0x5a,3,1)=>Some(HalfConvertKind::DoubleToHalf),
        _=>None
    };
    if let Some(kind)=scalar_convert{
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let widening=matches!(kind,HalfConvertKind::HalfToSingle|HalfConvertKind::HalfToDouble);
        let control=if broadcast{
            if raw>>6!=3{return Err(Local::Unsupported);}
            if widening{if ll!=0{return Err(Local::Unsupported);}HalfControl::Sae}
            else{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}
        }else{if ll!=0{return Err(Local::Unsupported);}HalfControl::Default};
        let scale=match kind{HalfConvertKind::HalfToSingle|HalfConvertKind::HalfToDouble=>2,HalfConvertKind::SingleToHalf=>4,HalfConvertKind::DoubleToHalf=>8};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ScalarConvertHalf{kind,destination,source1:v,source2,mask,control}));
    }
    // Packed FP16/FP32 and FP16/FP64 conversions.
    let half_convert=match (map,opcode,p1&3,p1>>7){
        (6,0x13,1,0)=>Some(HalfConvertKind::HalfToSingle),
        (5,0x1d,1,0)=>Some(HalfConvertKind::SingleToHalf),
        (5,0x5a,0,0)=>Some(HalfConvertKind::HalfToDouble),
        (5,0x5a,1,1)=>Some(HalfConvertKind::DoubleToHalf),
        _=>None
    };
    if let Some(kind)=half_convert{
        if v!=0{return Err(Local::Unsupported);}
        let widening=matches!(kind,HalfConvertKind::HalfToSingle|HalfConvertKind::HalfToDouble);
        let double=matches!(kind,HalfConvertKind::HalfToDouble|HalfConvertKind::DoubleToHalf);
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let controlled=broadcast&&raw>>6==3;
        let bc=broadcast&&!controlled;
        let control=if controlled{
            if widening{if ll!=0{return Err(Local::Unsupported);}HalfControl::Sae}
            else{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}
        }else{HalfControl::Default};
        let (width,vector_bytes)=if controlled{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let half_width=if !double&&width==VectorWidth::Bits512{VectorWidth::Bits256}else{VectorWidth::Bits128};
        let (destination_width,source_width)=if widening{(width,half_width)}else{(half_width,width)};
        let scale=if widening{if bc{2}else if double{vector_bytes/4}else{vector_bytes/2}}else if bc{if double{8}else{4}}else{vector_bytes};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=scale;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::ConvertHalf{kind,width,destination_width,source_width,destination,source2,mask,broadcast:bc,control}));
    }
    // Fused FP16 MAP6: orders 132/213/231, packed and scalar.
    if map==6{
        if p1&3!=1||p1&0x80!=0||!matches!(opcode,0x96..=0x9f|0xa6..=0xaf|0xb6..=0xbf){return Err(Local::Unsupported);}
        let order=match opcode>>4{9=>FmaOrder::Order132,10=>FmaOrder::Order213,_=>FmaOrder::Order231};
        let low=opcode&15;let scalar=low>=9&&low&1!=0;
        let kind=match low{6=>FmaKind::AddSub,7=>FmaKind::SubAdd,8|9=>FmaKind::Add,10|11=>FmaKind::Sub,12|13=>FmaKind::NegAdd,_=>FmaKind::NegSub};
        let at=i+5;let raw=take(b,at,1)?[0];let ll=(p2>>5)&3;
        let controlled=broadcast&&raw>>6==3;
        let bc=broadcast&&!controlled;
        let control=if controlled{match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}}else{HalfControl::Default};
        let (width,vector_bytes)=if scalar{
            if !controlled&&(ll!=0||bc){return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if controlled{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||bc{2}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::FusedHalf{kind,order,scalar,width,destination,source1:v,source2,mask,broadcast:bc,control}));
    }
    // MAP5 scalar F3 and packed NP W0. Decode EVEX.b before LL:
    // on register sources, LL is RC for ER, not vector length.
    if map==5{
        if !matches!(p1&3,0|2)||p1&0x80!=0{return Err(Local::Unsupported);}
        let scalar=p1&3==2;
        let kind=match opcode{
            0x51=>SseKind::Sqrt,0x58=>SseKind::Add,0x59=>SseKind::Mul,
            0x5c=>SseKind::Sub,0x5d=>SseKind::Min,0x5e=>SseKind::Div,0x5f=>SseKind::Max,
            _=>return Err(Local::Unsupported)
        };
        let unary=!scalar&&kind==SseKind::Sqrt;
        if unary&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        let ll=(p2>>5)&3;
        let register=raw>>6==3;
        let controlled=broadcast&&register;
        let control=if controlled{
            if matches!(kind,SseKind::Min|SseKind::Max){
                // Canonical SAE-only encoding, LL=00. Other ignored aliases excluded.
                if ll!=0{return Err(Local::Unsupported);}
                HalfControl::Sae
            }else{
                match ll{0=>HalfControl::NearestSae,1=>HalfControl::DownSae,2=>HalfControl::UpSae,_=>HalfControl::ZeroSae}
            }
        }else{HalfControl::Default};
        let (width,vector_bytes)=if scalar{
            // LLIG canonical subset when RC is not encoded.
            if !controlled&&(ll!=0||broadcast){return Err(Local::Unsupported);}
            (VectorWidth::Bits128,16)
        }else if controlled{(VectorWidth::Bits512,64)}
        else{match ll{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)}};
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if scalar||broadcast{2}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let source1=if unary{None}else{Some(v)};
        if scalar||controlled{return Ok((end,Op::ControlledHalf{kind,scalar,width,destination,source1,source2,mask,control}));}
        return Ok((end,Op::PackedHalf{kind,width,destination,source1,source2,mask,broadcast}));
    }
    let (width,vector_bytes)=match (p2>>5)&3{0=>(VectorWidth::Bits128,16),1=>(VectorWidth::Bits256,32),2=>(VectorWidth::Bits512,64),_=>return Err(Local::Unsupported)};
    // AVX512-BF16 precedes VNNI dispatch because opcode 52 is shared.
    // F3 72 = one-source conversion, F2 72 = two-source conversion,
    // F3 52 = dot-product accumulate. All use W0 and map 0F38.
    let bf16=match (map,opcode,p1&3){
        (2,0x72,2)=>Some(Bf16Kind::ConvertSingle),
        (2,0x72,3)=>Some(Bf16Kind::ConvertPair),
        (2,0x52,2)=>Some(Bf16Kind::DotProduct),
        _=>None
    };
    if let Some(kind)=bf16{
        let single=kind==Bf16Kind::ConvertSingle;
        if p1&0x80!=0||single&&v!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{4}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        let destination_width=if single{
            if width==VectorWidth::Bits512{VectorWidth::Bits256}else{VectorWidth::Bits128}
        }else{width};
        return Ok((end,Op::Bf16{kind,width,destination_width,destination,source1:if single{None}else{Some(v)},source2,mask,broadcast}));
    }
    // AVX512-VNNI: dword writemask and memory-only m32 broadcast.
    // Full tuple and broadcast tuple use different compressed disp8 scales.
    if let Some((kind,saturating))=dot_product_kind(map,opcode){
        if p1&3!=1||p1&0x80!=0{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{4}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::DotProduct{kind,saturating,width,evex:true,destination,source1:v,source2,mask,broadcast}));
    }
    // GFNI EVEX supports byte writemasks, and only affine memory forms
    // allow a 64-bit broadcast. Compressed disp8 scales with the tuple.
    if let Some(kind)=galois_kind(map,opcode){
        let immediate=kind!=GaloisKind::MultiplyBytes;
        if p1&3!=1||(p1&0x80!=0)!=immediate||broadcast&&!immediate{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        if broadcast&&raw>>6==3{return Err(Local::Unsupported);}
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let control=if immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate);
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=if broadcast{8}else{vector_bytes};}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::Galois{kind,encoding:GaloisEncoding::Evex,width,destination,source1:Some(v),source2,control,mask,broadcast}));
    }
    // EVEX crypto has full-vector tuples, no writemask, broadcast or SAE.
    if map!=1{
        let kind=vector_crypto_kind(map,opcode).ok_or(Local::Unsupported)?;
        if p1&3!=1||p1&0x80!=0||broadcast||mask!=WriteMask::None{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        let rex=0x40|((!p0>>5)&7);
        let (at,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let immediate=kind==CryptoKind::CarrylessMultiply;
        let control=if immediate{Some(take(b,at,1)?[0])}else{None};
        let end=at+usize::from(immediate);
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match finish_rip(mode,pc,end,rm){
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=vector_bytes;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::VectorCrypto{kind,width,evex:true,destination,source1:v,source2,control}));
    }
    // New families are classified before legacy 512-bit dispatch.
    // BW uses canonical W=0; DQ bitwise PS/PD uses W0/W1 respectively.
    // VL subset: ordinary packed float arithmetic, without broadcast.
    let extension=match (opcode,p1&3,p1>>7){
        (0xdc,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingAdd{signed:false}),8,CpuFeature::Avx512Bw)),
        (0xdd,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingAdd{signed:false}),16,CpuFeature::Avx512Bw)),
        (0xec,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingAdd{signed:true}),8,CpuFeature::Avx512Bw)),
        (0xed,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingAdd{signed:true}),16,CpuFeature::Avx512Bw)),
        (0xd8,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingSub{signed:false}),8,CpuFeature::Avx512Bw)),
        (0xd9,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingSub{signed:false}),16,CpuFeature::Avx512Bw)),
        (0xe8,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingSub{signed:true}),8,CpuFeature::Avx512Bw)),
        (0xe9,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::SaturatingSub{signed:true}),16,CpuFeature::Avx512Bw)),
        (0xd5,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::MultiplyLow),16,CpuFeature::Avx512Bw)),
        (0xe5,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::MultiplyHigh{signed:true}),16,CpuFeature::Avx512Bw)),
        (0xe4,1,0)=>Some((EvexExtensionKind::BwArithmetic(BwArithmeticKind::MultiplyHigh{signed:false}),16,CpuFeature::Avx512Bw)),
        (0xfc,1,0)=>Some((EvexExtensionKind::Integer(PackedKind::Add),8,CpuFeature::Avx512Bw)),
        (0xfd,1,0)=>Some((EvexExtensionKind::Integer(PackedKind::Add),16,CpuFeature::Avx512Bw)),
        (0xf8,1,0)=>Some((EvexExtensionKind::Integer(PackedKind::Sub),8,CpuFeature::Avx512Bw)),
        (0xf9,1,0)=>Some((EvexExtensionKind::Integer(PackedKind::Sub),16,CpuFeature::Avx512Bw)),
        (0x54|0x55|0x56|0x57,_,_) if format.is_some()=>Some((EvexExtensionKind::Float(sse_kind(opcode).ok_or(Local::Unsupported)?),if p1>>7==0{32}else{64},CpuFeature::Avx512Dq)),
        (0x58|0x59|0x5c|0x5d|0x5e|0x5f,_,_) if width!=VectorWidth::Bits512&&format.is_some()=>Some((EvexExtensionKind::Float(sse_kind(opcode).ok_or(Local::Unsupported)?),if p1>>7==0{32}else{64},CpuFeature::Avx512F)),
        _=>None
    };
    if let Some((kind,lane_bits,feature))=extension{
        if broadcast{return Err(Local::Unsupported);}
        let at=i+5;let raw=take(b,at,1)?[0];
        let rex=0x40|((!p0>>5)&7);
        let (end,reg,rm)=modrm(mode,pc,b,at,rex,address_override)?;
        let destination=reg|(((!p0>>4)&1)<<4);
        let source2=match rm{
            Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
            Operand::Memory(mut m)=>{if raw>>6==1{m.displacement*=vector_bytes;}VectorOperand::Memory(m)},
            _=>return Err(Local::Unsupported)
        };
        return Ok((end,Op::EvexExtension{kind,width,lane_bits,destination,source1:v,source2,mask,feature}));
    }
    if width!=VectorWidth::Bits512{return Err(Local::Unsupported);}
    // AVX512F integer dword/qword subset. pp=66, W distinguishes D/Q.
    let integer=if p1&3==1{
        match (opcode,p1>>7){
            (0xfe,0)=>Some(PackedKind::Add),(0xd4,1)=>Some(PackedKind::Add),
            (0xfa,0)=>Some(PackedKind::Sub),(0xfb,1)=>Some(PackedKind::Sub),
            (0xdb,_)=>Some(PackedKind::And),(0xdf,_)=>Some(PackedKind::AndNot),
            (0xeb,_)=>Some(PackedKind::Or),(0xef,_)=>Some(PackedKind::Xor),_=>None
        }
    }else{None};
    // Validate the floating prefix only for the floating opcode family.
    if integer.is_none()&&format.is_none(){return Err(Local::Unsupported);}
    // EVEX floating bitwise logic requires AVX512DQ, intentionally excluded.
    let kind=if integer.is_some(){SseKind::Add}else{match opcode{
        0x10|0x11=>SseKind::MoveUnaligned,0x28|0x29=>SseKind::MoveAligned,
        0x51=>SseKind::Sqrt,0x58=>SseKind::Add,0x59=>SseKind::Mul,
        0x5c=>SseKind::Sub,0x5d=>SseKind::Min,0x5e=>SseKind::Div,0x5f=>SseKind::Max,
        _=>return Err(Local::Unsupported)
    }};
    let is_move=matches!(kind,SseKind::MoveAligned|SseKind::MoveUnaligned);
    let three=!is_move&&kind!=SseKind::Sqrt;
    if !three&&v!=0{return Err(Local::Unsupported);}
    let modrm_at=i+5;
    let raw=take(b,modrm_at,1)?[0];
    if broadcast&&(raw>>6==3||is_move||kind==SseKind::Sqrt){return Err(Local::Unsupported);}
    let scale=if broadcast{if p1>>7==0{4}else{8}}else{64};
    // R/B/X retain their ordinary low-extension meaning for memory.
    // For mod=3, EVEX.X instead extends the vector r/m register to bit 4.
    let rex=0x40|((!p0>>5)&7);
    let (end,reg,rm)=modrm(mode,pc,b,modrm_at,rex,address_override)?;
    let reg=VectorOperand::Register(reg|(((!p0>>4)&1)<<4));
    let rm=match rm{
        Operand::Register(r)=>VectorOperand::Register(r|(((!p0>>6)&1)<<4)),
        Operand::Memory(mut m)=>{
            // Full vector tuple: disp8*N, N=64 bytes. disp32 is unscaled.
            if raw>>6==1{m.displacement*=scale;}
            VectorOperand::Memory(m)
        },
        _=>return Err(Local::Unsupported)
    };
    if let Some(kind)=integer{
        let VectorOperand::Register(destination)=reg else{unreachable!()};
        return Ok((end,Op::EvexInteger{kind,lane_bits:if p1>>7==0{32}else{64},destination,source1:v,source2:rm,mask,broadcast}));
    }
    let format=format.ok_or(Local::Unsupported)?;
    if broadcast{
        let (VectorOperand::Register(destination),VectorOperand::Memory(memory))=(reg,rm) else{return Err(Local::Unsupported);};
        return Ok((end,Op::EvexBroadcast{kind,format,destination,source1:v,memory,mask}));
    }
    let (destination,source2)=if matches!(opcode,0x11|0x29){(rm,reg)}else{(reg,rm)};
    if zero&&matches!(destination,VectorOperand::Memory(_)){return Err(Local::Unsupported);}
    Ok((end,Op::EvexFloat{kind,format,width:VectorWidth::Bits512,destination,source1:if three{Some(v)}else{None},source2,mask}))
}
fn explicit_memory(op:Op)->bool{
    match op{
        Op::BmiBinary{source1,source2,..}=>matches!(source1,Operand::Memory(_))||matches!(source2,Operand::Memory(_)),
        Op::BmiUnary{source,..}|Op::RotateRightImmediate{source,..}|Op::MultiplyUnsignedDouble{source,..}|Op::AddCarryChain{source,..}=>matches!(source,Operand::Memory(_)),
        Op::CryptoXmm{source,..}=>matches!(source,XmmOperand::Memory(_)),
        Op::EvexBroadcast{..}|Op::VectorGatherScatter{..}|Op::VexGather{..}=>true,
        Op::ScalarIntFpConvert{source2,..}|Op::HalfInteger{source2,..}=>matches!(source2,ConversionOperand::Memory(_)),
        Op::MaskTransfer{destination,source,..}=>matches!(destination,MaskOperand::Memory(_))||matches!(source,MaskOperand::Memory(_)),
        Op::BwConvert{destination,source,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source,VectorOperand::Memory(_)),
        Op::VectorCompact{destination,source,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source,VectorOperand::Memory(_)),
        Op::WideAbsolute{source,..}=>matches!(source,VectorOperand::Memory(_)),
        Op::VectorBroadcast{source,..}=>matches!(source,BroadcastSource::Memory(_)),
        Op::VexVectorBroadcast{source,..}=>matches!(source,VectorOperand::Memory(_)),
        Op::VectorIntFpConvert{source2,..}|Op::VectorFpConvert{source2,..}|Op::VectorFpPermute{source2,..}|Op::VectorFpShuffle{source2,..}=>matches!(source2,VectorOperand::Memory(_)),
        Op::VectorMove{destination,source2,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source2,VectorOperand::Memory(_)),
        Op::ScalarFpArithmetic{source2,..}|Op::VectorFpCompare{source2,..}|Op::VectorFpClass{source2,..}|Op::VectorFpCompareFlags{source2,..}|Op::VectorReduction{source2,..}|Op::VectorDecompose{source2,..}|Op::VectorRoot{source2,..}|Op::VectorArithmetic{source2,..}|Op::VectorLogical{source2,..}|Op::VectorBlend{source2,..}|Op::VexVectorBlend{source2,..}=>matches!(source2,VectorOperand::Memory(_)),
        Op::VectorFloatBlockTransfer{destination,source2,..}|Op::VectorBlockTransfer{destination,source2,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source2,VectorOperand::Memory(_)),
        Op::WideOrganize{source2,..}|Op::WideShift{source2,..}|Op::VectorRotate{source2,..}|Op::WideCompare{source2,..}|Op::WideArithmetic{source2,..}|Op::VectorIntersection{source2,..}|Op::VectorTernaryLogic{source2,..}|Op::VectorBitShuffleMask{source2,..}=>matches!(source2,VectorOperand::Memory(_)),
        Op::VectorConflict{source,..}|Op::VectorPopulation{source,..}=>matches!(source,VectorOperand::Memory(_)),
        Op::DoubleWideShift{source2,..}|Op::DoubleWordShift{source2,..}|Op::ByteOrganize{source2,..}|Op::VectorMaskTest{source2,..}|Op::BwAggregate{source2,..}|Op::BwPack{source2,..}|Op::BwShift{source2,..}|Op::BwCompare{source2,..}|Op::WordOrganize{source2,..}=>matches!(source2,VectorOperand::Memory(_)),
        Op::LegacyHalfConvert{destination,source,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source,VectorOperand::Memory(_)),
        Op::MoveHalf{destination,source2,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source2,VectorOperand::Memory(_)),
        Op::MoveHalfWord{destination,source}=>matches!(destination,ConversionOperand::Memory(_))||matches!(source,ConversionOperand::Memory(_)),
        Op::ComplexHalf{source2,..}|Op::HalfMath{source2,..}|Op::HalfCompare{source2,..}|Op::HalfClass{source2,..}|Op::HalfCompareFlags{source2,..}|Op::PackedHalfInteger{source2,..}|Op::ScalarConvertHalf{source2,..}|Op::ConvertHalf{source2,..}|Op::FusedHalf{source2,..}|Op::ControlledHalf{source2,..}|Op::PackedHalf{source2,..}|Op::Bf16{source2,..}|Op::DotProduct{source2,..}|Op::Galois{source2,..}|Op::VectorCrypto{source2,..}|Op::FusedFloat{source2,..}|Op::EvexInteger{source2,..}|Op::EvexExtension{source2,..}=>matches!(source2,VectorOperand::Memory(_)),
        Op::AvxFloat{destination,source2,..}|Op::AvxInteger{destination,source2,..}|Op::EvexFloat{destination,source2,..}=>matches!(destination,VectorOperand::Memory(_))||matches!(source2,VectorOperand::Memory(_)),
        Op::Sse{destination,source,..}|Op::PackedInteger{destination,source,..}|Op::HorizontalFloat{destination,source,..}|Op::ExtendedPacked{destination,source,..}|Op::RoundFloat{destination,source,..}=>matches!(destination,XmmOperand::Memory(_))||matches!(source,XmmOperand::Memory(_)),
        Op::ScalarConvert{destination,source,..}=>matches!(destination,ConversionOperand::Memory(_))||matches!(source,ConversionOperand::Memory(_)),
        Op::Binary{destination,source,..}=>matches!(destination,Operand::Memory(_))||matches!(source,Operand::Memory(_)),
        Op::BinaryImmediate{operand,..}|Op::Unary{operand,..}=>matches!(operand,Operand::Memory(_)),
        Op::ExtendMove{source,..}|Op::Multiply{source,..}|Op::MultiplyImmediate{source,..}|Op::ConditionalMove{source,..}|Op::CountBits{source,..}=>matches!(source,Operand::Memory(_)),
        Op::SetCondition{destination,..}|Op::DoubleShift{destination,..}|Op::Exchange{destination,..}=>matches!(destination,Operand::Memory(_)),
        Op::CompareExchangePair{..}=>true,
        Op::Shift{operand,..}|Op::Bit{operand,..}|Op::BitScan{source:operand,..}=>matches!(operand,Operand::Memory(_)),
        // LEA computes an offset; it is not a segmented memory access.
        _=>false
    }
}
fn segment_prefix(b:u8)->Option<Segment>{match b{
    0x26=>Some(Segment::Es),0x2e=>Some(Segment::Cs),0x36=>Some(Segment::Ss),
    0x3e=>Some(Segment::Ds),0x64=>Some(Segment::Fs),0x65=>Some(Segment::Gs),_=>None
}}
fn lockable(op:Op)->bool{
    fn alu(k:BinaryKind)->bool{matches!(k,BinaryKind::Add|BinaryKind::Or|BinaryKind::Adc|BinaryKind::Sbb|BinaryKind::And|BinaryKind::Sub|BinaryKind::Xor)}
    match op{
        Op::Binary{kind,destination:Operand::Memory(_),..}|Op::BinaryImmediate{kind,operand:Operand::Memory(_),..}=>alu(kind),
        Op::Unary{kind:UnaryKind::Inc|UnaryKind::Dec|UnaryKind::Not|UnaryKind::Neg,operand:Operand::Memory(_),..}=>true,
        Op::Bit{kind:BitKind::Set|BitKind::Reset|BitKind::Complement,operand:Operand::Memory(_),..}=>true,
        Op::Exchange{destination:Operand::Memory(_),..}|Op::CompareExchangePair{..}=>true,
        _=>false
    }
}
fn string_kind(opcode:u8)->Option<StringKind>{match opcode{
    0xa4|0xa5=>Some(StringKind::Movs),0xa6|0xa7=>Some(StringKind::Cmps),
    0xaa|0xab=>Some(StringKind::Stos),0xac|0xad=>Some(StringKind::Lods),
    0xae|0xaf=>Some(StringKind::Scas),_=>None
}}
fn one(mode:Mode,pc:u64,b:&[u8])->Result<(usize,Op,u8,Option<Segment>,bool),Local>{
    let mut i=0;
    let mut rex=0u8;
    let mut override16=false;let mut address_override=false;let mut segment=None;let mut group1=None;
    while let Some(prefix)=b.get(i){match *prefix{
        0x66 if !override16=>{override16=true;i+=1;},
        0x67 if !address_override=>{address_override=true;i+=1;},
        0x66|0x67=>return Err(Local::Unsupported),
        v @ (0xf0|0xf2|0xf3)=>{if group1.is_some(){return Err(Local::Unsupported);}group1=Some(v);i+=1;},
        v if segment_prefix(v).is_some()=>{
            let seg=segment_prefix(v).unwrap();
            if segment.is_some()||mode==Mode::X64&&!matches!(seg,Segment::Fs|Segment::Gs){return Err(Local::Unsupported);}
            segment=Some(seg);i+=1;
        },
        _=>break
    }}
    if mode==Mode::X64&&b.get(i).is_some_and(|v|(0x40..=0x4f).contains(v)){
        rex=b[i];i+=1;
    }
    let opcode=*b.get(i).ok_or(Local::Truncated)?;
    // The escape byte alone is not enough to select a mandatory-prefix map.
    // Classify a missing secondary opcode before rejecting unsupported forms.
    if opcode==0x0f{take(b,i+1,1)?;}
    let locked=group1==Some(0xf0);
    let (n,op)=if opcode==0x62{
        if rex!=0||override16||group1.is_some(){return Err(Local::Unsupported);}
        let (n,op)=evex(mode,pc,b,i,address_override)?;
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (n,op)
    }else if matches!(opcode,0xc4|0xc5){
        // VEX carries its own mandatory-prefix and register-extension fields.
        if rex!=0||override16||group1.is_some(){return Err(Local::Unsupported);}
        let (n,op)=vex(mode,pc,b,i,address_override)?;
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (n,op)
    }else if let Some(kind)=string_kind(opcode){
        // Conservatively accept only REX.W, not ignored register-extension bits.
        if rex!=0&&rex!=0x48||locked{return Err(Local::Unsupported);}
        let compare=matches!(kind,StringKind::Cmps|StringKind::Scas);
        let repeat=match group1{
            None=>Repeat::None,Some(0xf3) if compare=>Repeat::Repe,Some(0xf3)=>Repeat::Rep,
            Some(0xf2) if compare=>Repeat::Repne,_=>return Err(Local::Unsupported)
        };
        // Segment override applies to source only, never fixed ES destination.
        if segment.is_some()&&!matches!(kind,StringKind::Movs|StringKind::Cmps|StringKind::Lods){return Err(Local::Unsupported);}
        let width=if opcode&1==0{8}else if rex&8!=0{64}else if override16{16}else{32};
        (i+1,Op::String{kind,width,repeat})
    }else if group1==Some(0xf3)&&opcode==0x90{
        if rex!=0||override16||address_override||segment.is_some(){return Err(Local::Unsupported);}
        (i+1,Op::Pause)
    }else if opcode==0x0f&&matches!(b.get(i+1),Some(0x7c|0x7d|0xd0)){
        if rex&8!=0||locked{return Err(Local::Unsupported);}
        let format=match (override16,group1){
            (true,None)=>FloatFormat::PackedDouble,(false,Some(0xf2))=>FloatFormat::PackedSingle,_=>return Err(Local::Unsupported)
        };
        let kind=match b[i+1]{0x7c=>HorizontalKind::Add,0x7d=>HorizontalKind::Sub,_=>HorizontalKind::AddSub};
        let (end,reg,rm)=modrm(mode,pc,b,i+2,rex,address_override)?;
        let op=Op::HorizontalFloat{kind,format,destination:XmmOperand::Register(reg),source:xmm_operand(rm)?};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if opcode==0x0f&&b.get(i+1)==Some(&0x38)
        &&matches!((override16,group1),(true,None)|(false,Some(0xf3)))
        &&take(b,i+2,1)?[0]==0xf6{
        // Mandatory 66 is ADCX, mandatory F3 is ADOX; not a 16-bit override.
        let chain=if override16{CarryChain::Carry}else{CarryChain::Overflow};
        let width=if rex&8!=0{64}else{32};
        let (end,destination,source)=modrm(mode,pc,b,i+3,rex,address_override)?;
        let op=Op::AddCarryChain{chain,width,destination,source};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if opcode==0x0f&&matches!(b.get(i+1),Some(0x38|0x3a)){
        // Read the third opcode before deciding the mandatory-prefix family.
        if group1.is_some()||rex&8!=0{return Err(Local::Unsupported);}
        let tertiary=take(b,i+2,1)?[0];
        let crypto=match (override16,b[i+1],tertiary){
            (true,0x38,0xdb)=>Some((CryptoKind::AesInverseMix,false)),
            (true,0x38,0xdc)=>Some((CryptoKind::AesEncrypt,false)),
            (true,0x38,0xdd)=>Some((CryptoKind::AesEncryptLast,false)),
            (true,0x38,0xde)=>Some((CryptoKind::AesDecrypt,false)),
            (true,0x38,0xdf)=>Some((CryptoKind::AesDecryptLast,false)),
            (true,0x3a,0xdf)=>Some((CryptoKind::AesKeygen,true)),
            (true,0x3a,0x44)=>Some((CryptoKind::CarrylessMultiply,true)),
            (false,0x38,0xc8)=>Some((CryptoKind::Sha1NextE,false)),
            (false,0x38,0xc9)=>Some((CryptoKind::Sha1Message1,false)),
            (false,0x38,0xca)=>Some((CryptoKind::Sha1Message2,false)),
            (false,0x38,0xcb)=>Some((CryptoKind::Sha256Rounds2,false)),
            (false,0x38,0xcc)=>Some((CryptoKind::Sha256Message1,false)),
            (false,0x38,0xcd)=>Some((CryptoKind::Sha256Message2,false)),
            (false,0x3a,0xcc)=>Some((CryptoKind::Sha1Rounds4,true)),
            _=>None
        };
        let galois=if override16{galois_kind(if b[i+1]==0x38{2}else{3},tertiary)}else{None};
        let (end,op)=if let Some(kind)=galois{
            let immediate=kind!=GaloisKind::MultiplyBytes;
            let (at,destination,rm)=modrm(mode,pc,b,i+3,rex,address_override)?;
            let control=if immediate{Some(take(b,at,1)?[0])}else{None};
            let end=at+usize::from(immediate);
            (end,Op::Galois{kind,encoding:GaloisEncoding::Legacy,width:VectorWidth::Bits128,destination,source1:None,source2:vector_operand(finish_rip(mode,pc,end,rm))?,control,mask:WriteMask::None,broadcast:false})
        }else if let Some((kind,immediate))=crypto{
            let (at,destination,rm)=modrm(mode,pc,b,i+3,rex,address_override)?;
            let control=if immediate{Some(take(b,at,1)?[0])}else{None};
            let end=at+usize::from(immediate);
            let source=xmm_operand(finish_rip(mode,pc,end,rm))?;
            (end,Op::CryptoXmm{kind,destination,source,control,implicit_xmm0:kind==CryptoKind::Sha256Rounds2})
        }else if !override16{return Err(Local::Unsupported);}
        else if b[i+1]==0x38{
            let (kind,lane_bits,feature)=extended_packed_kind(tertiary).ok_or(Local::Unsupported)?;
            let (end,reg,rm)=modrm(mode,pc,b,i+3,rex,address_override)?;
            (end,Op::ExtendedPacked{kind,lane_bits,feature,destination:XmmOperand::Register(reg),source:xmm_operand(rm)?})
        }else{
            let format=match tertiary{0x08=>RoundFormat::PackedSingle,0x09=>RoundFormat::PackedDouble,0x0a=>RoundFormat::ScalarSingle,0x0b=>RoundFormat::ScalarDouble,_=>return Err(Local::Unsupported)};
            let (at,reg,rm)=modrm(mode,pc,b,i+3,rex,address_override)?;
            let control=take(b,at,1)?[0];
            // Preserve all encoded control bits, without evaluating MXCSR.
            let end=at+1;
            (end,Op::RoundFloat{format,destination:XmmOperand::Register(reg),source:xmm_operand(finish_rip(mode,pc,end,rm))?,control})
        };
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if opcode==0x0f&&b.get(i+1).copied().and_then(packed_kind).is_some(){
        let secondary=b[i+1];let (mut kind,lane_bits)=packed_kind(secondary).unwrap();
        // 66 selects XMM rather than MMX. F3 selects MOVDQU only.
        if rex&8!=0||locked{return Err(Local::Unsupported);}
        match (override16,group1){
            (true,None)=>{},
            (false,Some(0xf3)) if matches!(secondary,0x6f|0x7f)=>kind=PackedKind::MoveUnaligned,
            _=>return Err(Local::Unsupported)
        }
        let (end,reg,rm)=modrm(mode,pc,b,i+2,rex,address_override)?;
        let rm=xmm_operand(rm)?;let reg=XmmOperand::Register(reg);
        let (destination,source)=if secondary==0x7f{(rm,reg)}else{(reg,rm)};
        let op=Op::PackedInteger{kind,lane_bits,destination,source};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if opcode==0x0f&&matches!(b.get(i+1),Some(0x2a|0x2c|0x2d)){
        // Scalar signed integer conversions: F3=single, F2=double. REX.W selects 64-bit integer.
        if override16||locked{return Err(Local::Unsupported);}
        let float_bits=match group1{Some(0xf3)=>32,Some(0xf2)=>64,_=>return Err(Local::Unsupported)};
        let int_bits=if rex&8!=0{64}else{32};
        let kind=match b[i+1]{0x2a=>ConversionKind::IntToFloat,0x2c=>ConversionKind::FloatToIntTruncated,_=>ConversionKind::FloatToIntRounded};
        let (end,reg,rm)=modrm(mode,pc,b,i+2,rex,address_override)?;
        let to_float=kind==ConversionKind::IntToFloat;
        let destination=if to_float{ConversionOperand::Xmm(reg)}else{ConversionOperand::Gpr(reg)};
        let source=conversion_rm(rm,to_float)?;
        let op=Op::ScalarConvert{kind,float_bits,int_bits,destination,source};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if opcode==0x0f&&b.get(i+1).copied().and_then(sse_kind).is_some(){
        let secondary=b[i+1];
        let kind=sse_kind(secondary).unwrap();
        // No conflicting mandatory prefixes, ignored REX.W, or LOCK in this subset.
        if locked||rex&8!=0||override16&&group1.is_some(){return Err(Local::Unsupported);}
        let format=match group1{
            Some(0xf3)=>FloatFormat::ScalarSingle,Some(0xf2)=>FloatFormat::ScalarDouble,
            None if override16=>FloatFormat::PackedDouble,None=>FloatFormat::PackedSingle,_=>return Err(Local::Unsupported)
        };
        if matches!(format,FloatFormat::ScalarSingle|FloatFormat::ScalarDouble)&&matches!(kind,SseKind::MoveAligned|SseKind::And|SseKind::AndNot|SseKind::Or|SseKind::Xor){return Err(Local::Unsupported);}
        let (end,reg,rm)=modrm(mode,pc,b,i+2,rex,address_override)?;
        let rm=xmm_operand(rm)?;let reg=XmmOperand::Register(reg);
        let (destination,source)=if matches!(secondary,0x11|0x29){(rm,reg)}else{(reg,rm)};
        let op=Op::Sse{kind,format,destination,source};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else if group1==Some(0xf3)&&opcode==0x0f{
        let secondary=take(b,i+1,1)?[0];
        let kind=match secondary{0xb8=>CountKind::Population,0xbc=>CountKind::TrailingZeros,0xbd=>CountKind::LeadingZeros,_=>return Err(Local::Unsupported)};
        let width=if rex&8!=0{64}else if override16{16}else{32};
        let (end,destination,source)=modrm(mode,pc,b,i+2,rex,address_override)?;
        let op=Op::CountBits{kind,width,destination,source};
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        (end,op)
    }else{
        if matches!(group1,Some(0xf2|0xf3)){return Err(Local::Unsupported);}
        let (n,op)=one_opcode(mode,pc,b,i,rex,override16,address_override)?;
        if segment.is_some()&&!explicit_memory(op){return Err(Local::Unsupported);}
        if locked&&!lockable(op){return Err(Local::Unsupported);}
        (n,op)
    };
    let address_width=match (mode,address_override){(Mode::X86,false)|(Mode::X64,true)=>32,(Mode::X86,true)=>16,(Mode::X64,false)=>64};
    // Keep the architectural instruction-length limit explicit.
    if n>15{return Err(Local::Unsupported);}
    Ok((n,op,address_width,segment,locked))
}
fn one_opcode(mode:Mode,pc:u64,b:&[u8],mut i:usize,rex:u8,override16:bool,address_override:bool)->Result<(usize,Op),Local>{
    let opcode=*b.get(i).ok_or(Local::Truncated)?;i+=1;
    // Only one REX and only on the forms explicitly supported below.
    // Unique 66/67 in either order before optional single REX.
    // 67 is accepted only for explicitly supported memory forms, not ignored prefixes.
    if address_override&&!matches!(opcode,0x00..=0x03|0x08..=0x0b|0x10..=0x13|0x18..=0x1b|0x20..=0x23|0x28..=0x2b|0x30..=0x33|0x38..=0x3b|0x69|0x6b|0x80|0x81|0x83|0x84..=0x87|0x88..=0x8b|0x8d|0xc0|0xc1|0xc6|0xc7|0xd0..=0xd3|0xf6|0xf7|0xff|0x0f){return Err(Local::Unsupported);}
    let operand_width=if rex&8!=0{64}else if override16{16}else{32};
    if (0xb0..=0xb7).contains(&opcode){
        let raw=u64::from(take(b,i,1)?[0]);
        return Ok((i+1,Op::BinaryImmediate{kind:BinaryKind::Mov,width:8,operand:byte_register((opcode&7)|((rex&1)<<3),rex),immediate:Immediate{encoded_bits:8,raw,value:raw}}));
    }
    if (0xb8..=0xbf).contains(&opcode){
        let width=operand_width;
        let n=match width{64=>8,16=>2,_=>4};
        let raw=take(b,i,n)?;
        let mut padded=[0u8;8];padded[..n].copy_from_slice(raw);
        return Ok((i+n,Op::MoveImmediate{register:(opcode&7)|((rex&1)<<3),width,value:u64::from_le_bytes(padded)}));
    }
    if (0x50..=0x5f).contains(&opcode){
        return Ok((i,Op::PushPop{pop:opcode>=0x58,register:(opcode&7)|((rex&1)<<3),width:if override16{16}else if mode==Mode::X64{64}else{32}}));
    }
    if matches!(opcode,0x86|0x87){
        let (end,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
        let width=if opcode==0x86{8}else{operand_width};
        let (destination,source)=if width==8{(byte_operand(rm,rex),byte_register(reg,rex))}else{(rm,Operand::Register(reg))};
        return Ok((end,Op::Exchange{kind:ExchangeKind::Xchg,width,destination,source}));
    }
    // 90 and prefixed 90 stay under the existing conservative NOP policy.
    if (0x91..=0x97).contains(&opcode){
        if rex&6!=0{return Err(Local::Unsupported);}
        return Ok((i,Op::Exchange{kind:ExchangeKind::Xchg,width:operand_width,destination:Operand::Register(0),source:Operand::Register((opcode&7)|((rex&1)<<3))}));
    }
    let binary=match opcode{
        0x88..=0x8b=>Some(BinaryKind::Mov),0x00..=0x03=>Some(BinaryKind::Add),
        0x08..=0x0b=>Some(BinaryKind::Or),0x10..=0x13=>Some(BinaryKind::Adc),0x18..=0x1b=>Some(BinaryKind::Sbb),0x20..=0x23=>Some(BinaryKind::And),
        0x28..=0x2b=>Some(BinaryKind::Sub),0x30..=0x33=>Some(BinaryKind::Xor),
        0x38..=0x3b=>Some(BinaryKind::Cmp),0x84|0x85=>Some(BinaryKind::Test),_=>None
    };
    if let Some(kind)=binary{
        let (n,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
        let width=if opcode&1==0{8}else{operand_width};
        let (reg,rm)=if width==8{(byte_register(reg,rex),byte_operand(rm,rex))}else{(Operand::Register(reg),rm)};
        let (destination,source)=if opcode&2!=0{(reg,rm)}else{(rm,reg)};
        return Ok((n,Op::Binary{kind,width,destination,source}));
    }
    if opcode==0x8d{
        let (n,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
        let Operand::Memory(memory)=rm else{return Err(Local::Unsupported);};
        return Ok((n,Op::Lea{width:operand_width,destination:reg,memory}));
    }
    // Group 2: preserve encoded counts, not computed flag or register values.
    if matches!(opcode,0xc0|0xc1|0xd0..=0xd3){
        if rex&4!=0{return Err(Local::Unsupported);}
        let selector=(take(b,i,1)?[0]>>3)&7;
        let kind=match selector{0=>ShiftKind::Rol,1=>ShiftKind::Ror,2=>ShiftKind::Rcl,3=>ShiftKind::Rcr,4=>ShiftKind::Shl,5=>ShiftKind::Shr,7=>ShiftKind::Sar,_=>return Err(Local::Unsupported)};
        let width=if opcode&1==0{8}else{operand_width};
        let (at,_,rm)=modrm(mode,pc,b,i,rex,address_override)?;
        let (end,count)=match opcode{0xc0|0xc1=>(at+1,ShiftCount::Immediate(take(b,at,1)?[0])),0xd0|0xd1=>(at,ShiftCount::One),_=>(at,ShiftCount::Cl)};
        let operand=if width==8{byte_operand(rm,rex)}else{rm};
        return Ok((end,Op::Shift{kind,width,operand:finish_rip(mode,pc,end,operand),count}));
    }
    // Group selectors are the raw three ModRM bits, not extended by REX.R.
    // This subset conservatively excludes REX.R on group opcodes.
    if matches!(opcode,0x80|0x81|0x83|0xc6|0xc7|0xf6|0xf7|0xff){
        if rex&4!=0{return Err(Local::Unsupported);}
        let selector=(take(b,i,1)?[0]>>3)&7;
        let width=if matches!(opcode,0x80|0xc6|0xf6){8}else{operand_width};
        if opcode==0xff{
            let kind=match selector{0=>UnaryKind::Inc,1=>UnaryKind::Dec,2=>UnaryKind::Call,4=>UnaryKind::Jump,6=>UnaryKind::Push,_=>return Err(Local::Unsupported)};
            let (end,_,operand)=modrm(mode,pc,b,i,rex,address_override)?;
            if override16&&matches!(kind,UnaryKind::Call|UnaryKind::Jump){return Err(Local::Unsupported);}
            let width=if matches!(kind,UnaryKind::Call|UnaryKind::Jump|UnaryKind::Push)&&mode==Mode::X64{if override16{16}else{64}}else{width};
            return Ok((end,Op::Unary{kind,width,operand}));
        }
        if matches!(opcode,0xf6|0xf7)&&selector>=2{
            let kind=match selector{2=>UnaryKind::Not,3=>UnaryKind::Neg,4=>UnaryKind::Mul,5=>UnaryKind::Imul,6=>UnaryKind::Div,_=>UnaryKind::Idiv};
            let (end,_,operand)=modrm(mode,pc,b,i,rex,address_override)?;
            return Ok((end,Op::Unary{kind,width,operand:if width==8{byte_operand(operand,rex)}else{operand}}));
        }
        let kind=match opcode{
            0x80|0x81|0x83=>[BinaryKind::Add,BinaryKind::Or,BinaryKind::Adc,BinaryKind::Sbb,BinaryKind::And,BinaryKind::Sub,BinaryKind::Xor,BinaryKind::Cmp][selector as usize],
            0xc6|0xc7 if selector==0=>BinaryKind::Mov,
            0xf6|0xf7 if selector==0=>BinaryKind::Test,
            _=>return Err(Local::Unsupported)
        };
        let (at,_,operand)=modrm(mode,pc,b,i,rex,address_override)?;
        let operand=if width==8{byte_operand(operand,rex)}else{operand};
        let n=if width==8||opcode==0x83{1}else if width==16{2}else{4};
        let value=immediate(b,at,n,width)?;
        let end=at+n;
        return Ok((end,Op::BinaryImmediate{kind,width,operand:finish_rip(mode,pc,end,operand),immediate:value}));
    }
    if matches!(opcode,0x05|0x0d|0x15|0x1d|0x25|0x2d|0x35|0x3d|0xa9){
        let kind=match opcode{0x05=>BinaryKind::Add,0x0d=>BinaryKind::Or,0x15=>BinaryKind::Adc,0x1d=>BinaryKind::Sbb,
            0x25=>BinaryKind::And,0x2d=>BinaryKind::Sub,0x35=>BinaryKind::Xor,0x3d=>BinaryKind::Cmp,_=>BinaryKind::Test};
        let width=operand_width;
        let n=if width==16{2}else{4};
        let value=immediate(b,i,n,width)?;
        return Ok((i+n,Op::BinaryImmediate{kind,width,operand:Operand::Register(0),immediate:value}));
    }
    // Selected unprefixed two-byte legacy map; mandatory F3 count forms handled above.
    if opcode==0x0f{
        let secondary=take(b,i,1)?[0];
        if matches!(secondary,0xb0|0xb1|0xc0|0xc1){
            i+=1;
            let (end,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            let width=if secondary&1==0{8}else{operand_width};
            let (destination,source)=if width==8{(byte_operand(rm,rex),byte_register(reg,rex))}else{(rm,Operand::Register(reg))};
            let kind=if secondary<0xc0{ExchangeKind::Cmpxchg}else{ExchangeKind::Xadd};
            return Ok((end,Op::Exchange{kind,width,destination,source}));
        }
        if secondary==0xc7{
            i+=1;
            if override16||rex&4!=0||(take(b,i,1)?[0]>>3)&7!=1{return Err(Local::Unsupported);}
            let (end,_,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            let Operand::Memory(memory)=rm else{return Err(Local::Unsupported);};
            return Ok((end,Op::CompareExchangePair{width:if rex&8!=0{128}else{64},memory}));
        }
        if secondary==0xae{
            i+=1;
            if rex!=0||override16||address_override{return Err(Local::Unsupported);}
            let kind=match take(b,i,1)?[0]{0xe8=>FenceKind::Load,0xf0=>FenceKind::Full,0xf8=>FenceKind::Store,_=>return Err(Local::Unsupported)};
            return Ok((i+1,Op::Fence{kind}));
        }
        if matches!(secondary,0xa4|0xa5|0xac|0xad){
            i+=1;
            let (at,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            let (end,count)=if secondary&1==0{(at+1,ShiftCount::Immediate(take(b,at,1)?[0]))}else{(at,ShiftCount::Cl)};
            return Ok((end,Op::DoubleShift{right:secondary&8!=0,width:operand_width,destination:finish_rip(mode,pc,end,rm),source:reg,count}));
        }
        if matches!(secondary,0xa3|0xab|0xb3|0xbb|0xba){
            i+=1;
            let kind=if secondary==0xba{
                if rex&4!=0{return Err(Local::Unsupported);}
                match (take(b,i,1)?[0]>>3)&7{4=>BitKind::Test,5=>BitKind::Set,6=>BitKind::Reset,7=>BitKind::Complement,_=>return Err(Local::Unsupported)}
            }else{match secondary{0xa3=>BitKind::Test,0xab=>BitKind::Set,0xb3=>BitKind::Reset,_=>BitKind::Complement}};
            let (at,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            let (end,index)=if secondary==0xba{(at+1,BitIndex::Immediate(take(b,at,1)?[0]))}else{(at,BitIndex::Register(reg))};
            return Ok((end,Op::Bit{kind,width:operand_width,operand:finish_rip(mode,pc,end,rm),index}));
        }
        if matches!(secondary,0xbc|0xbd){
            i+=1;
            let (end,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            return Ok((end,Op::BitScan{reverse:secondary==0xbd,width:operand_width,destination:reg,source:rm}));
        }
        if matches!(secondary,0xb6|0xb7|0xbe|0xbf|0xaf|0x40..=0x4f|0x90..=0x9f){
            i+=1;
            // SETcc has a reserved/ignored reg field; accept canonical /0 only.
            if (0x90..=0x9f).contains(&secondary)&&(rex&4!=0||take(b,i,1)?[0]&0x38!=0){
                return Err(Local::Unsupported);
            }
            let (end,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
            let op=match secondary{
                0xb6|0xb7|0xbe|0xbf=>{
                    let source_width=if secondary&1==0{8}else{16};
                    if source_width>=operand_width{return Err(Local::Unsupported);}
                    Op::ExtendMove{signed:secondary&8!=0,destination_width:operand_width,source_width,destination:reg,source:if source_width==8{byte_operand(rm,rex)}else{rm}}
                },
                0xaf=>Op::Multiply{width:operand_width,destination:reg,source:rm},
                0x40..=0x4f=>Op::ConditionalMove{condition:secondary&15,width:operand_width,destination:reg,source:rm},
                _=>Op::SetCondition{condition:secondary&15,destination:byte_operand(rm,rex)}
            };
            return Ok((end,op));
        }
    }
    if matches!(opcode,0x69|0x6b){
        let (at,reg,rm)=modrm(mode,pc,b,i,rex,address_override)?;
        let n=if opcode==0x6b{1}else if operand_width==16{2}else{4};
        let value=immediate(b,at,n,operand_width)?;
        let end=at+n;
        return Ok((end,Op::MultiplyImmediate{width:operand_width,destination:reg,source:finish_rip(mode,pc,end,rm),immediate:value}));
    }
    if rex!=0||override16||address_override{return Err(Local::Unsupported);}
    match opcode{
        0x90=>Ok((i,Op::Nop)),
        0xc3=>Ok((i,Op::Return)),
        0xcc=>Ok((i,Op::Breakpoint)),
        0x40..=0x4f if mode==Mode::X86=>Ok((i,Op::IncDec{decrement:opcode>=0x48,register:opcode&7})),
        0xe8|0xe9=>{
            let d=i32::from_le_bytes(take(b,i,4)?.try_into().unwrap());
            let n=i+4;
            Ok((n,Op::Branch{call:opcode==0xe8,condition:None,target:target(mode,pc+n as u64,i64::from(d))}))
        },
        0xeb|0x70..=0x7f=>{
            let d=take(b,i,1)?[0] as i8;
            let n=i+1;
            Ok((n,Op::Branch{call:false,condition:if opcode==0xeb{None}else{Some(opcode&15)},target:target(mode,pc+n as u64,i64::from(d))}))
        },
        0x0f=>{
            let next=take(b,i,1)?[0];i+=1;
            if !(0x80..=0x8f).contains(&next){return Err(Local::Unsupported);}
            let d=i32::from_le_bytes(take(b,i,4)?.try_into().unwrap());
            let n=i+4;
            Ok((n,Op::Branch{call:false,condition:Some(next&15),target:target(mode,pc+n as u64,i64::from(d))}))
        },
        _=>Err(Local::Unsupported)
    }
}
/// Return the verified prefix only, with exact stopping offset. A partial
/// window is never represented as complete. All reads are bounded.
pub fn decode(mode:Mode,pc:u64,bytes:&[u8])->Result<Page,Error>{
    validate(mode,pc,bytes.len())?;
    let mut instructions=Vec::new();let mut i=0;
    while i<bytes.len(){
        match one(mode,pc+i as u64,&bytes[i..]){
            Ok((n,op,address_width,segment_override,locked))=>{
                // Fail closed at the public boundary, even if a future opcode
                // handler violates the internal progress/length contract.
                if n==0||n>15||n>bytes.len()-i{
                    return Ok(Page{instructions,consumed:i,stop:Stop::Unsupported{offset:i}});
                }
                instructions.push(Instruction{address:pc+i as u64,bytes:bytes[i..i+n].to_vec(),op,address_width,segment_override,locked});
                i+=n;
            },
            Err(Local::Unsupported)=>return Ok(Page{instructions,consumed:i,stop:Stop::Unsupported{offset:i}}),
            Err(Local::Truncated)=>return Ok(Page{instructions,consumed:i,stop:Stop::Truncated{offset:i}}),
        }
    }
    Ok(Page{instructions,consumed:i,stop:Stop::Complete})
}
pub fn read<R:Read+Seek>(s:&mut ReadSession<R>,offset:u64,mode:Mode,pc:u64,size:usize)->io::Result<Page>{
    s.cancellation.check()?;
    validate(mode,pc,size).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"invalid x86 window"))?;
    let w=s.read_window(offset,size)?;
    let p=decode(mode,pc,&w.bytes).map_err(|_|io::Error::new(io::ErrorKind::InvalidData,"invalid x86 window"))?;
    s.cancellation.check()?;Ok(p)
}
