//! Stable architecture-scoped family IDs and bounded binary projection.
//! No operand evaluation, execution, text from Debug, or file access.
use crate::{instruction_route as route, x86_decode as x86, a32_decode as a32,
    thumb_decode as thumb, aarch64_decode as a64};
use route::{Architecture, Page};

pub const VERSION:u8=1;
pub const MAX_INPUT:usize=4096;
pub const MAX_OUTPUT:usize=16+MAX_INPUT*12;
const HEADER:usize=16;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error { Length, Decode(route::DecodeError), Invariant }

/// Frozen wire IDs. Append new IDs explicitly; never renumber existing entries.
pub fn family_name(arch:Architecture,id:u16)->Option<&'static str>{
    match arch {
        Architecture::X86|Architecture::X64=>match id{
            1=>Some("Nop"),
            2=>Some("Return"),
            3=>Some("Breakpoint"),
            4=>Some("Pause"),
            5=>Some("CountBits"),
            6=>Some("Sse"),
            7=>Some("PackedInteger"),
            8=>Some("HorizontalFloat"),
            9=>Some("ExtendedPacked"),
            10=>Some("RoundFloat"),
            11=>Some("AvxFloat"),
            12=>Some("AvxZero"),
            13=>Some("EvexFloat"),
            14=>Some("EvexBroadcast"),
            15=>Some("EvexInteger"),
            16=>Some("VectorMaskConvert"),
            17=>Some("VectorMaskTest"),
            18=>Some("MaskShift"),
            19=>Some("MaskUnpack"),
            20=>Some("MaskCompute"),
            21=>Some("MaskTest"),
            22=>Some("MaskTransfer"),
            23=>Some("MaskWord"),
            24=>Some("FusedFloat"),
            25=>Some("BmiBinary"),
            26=>Some("BmiUnary"),
            27=>Some("RotateRightImmediate"),
            28=>Some("MultiplyUnsignedDouble"),
            29=>Some("AddCarryChain"),
            30=>Some("CryptoXmm"),
            31=>Some("VectorCrypto"),
            32=>Some("Galois"),
            33=>Some("DotProduct"),
            34=>Some("Bf16"),
            35=>Some("PackedHalf"),
            36=>Some("ControlledHalf"),
            37=>Some("ConvertHalf"),
            38=>Some("ScalarConvertHalf"),
            39=>Some("HalfInteger"),
            40=>Some("PackedHalfInteger"),
            41=>Some("HalfCompare"),
            42=>Some("HalfClass"),
            43=>Some("HalfCompareFlags"),
            44=>Some("HalfMath"),
            45=>Some("BwAggregate"),
            46=>Some("BwConvert"),
            47=>Some("BwPack"),
            48=>Some("BwShift"),
            49=>Some("BwCompare"),
            50=>Some("VectorCompact"),
            51=>Some("DoubleWideShift"),
            52=>Some("VectorBlockTransfer"),
            53=>Some("VectorFpCompare"),
            54=>Some("VectorFpClass"),
            55=>Some("VectorFpCompareFlags"),
            56=>Some("VectorReduction"),
            57=>Some("VectorDecompose"),
            58=>Some("VectorRoot"),
            59=>Some("VexGather"),
            60=>Some("VectorGatherScatter"),
            61=>Some("ScalarIntFpConvert"),
            62=>Some("VectorIntFpConvert"),
            63=>Some("VectorFpConvert"),
            64=>Some("VectorFpPermute"),
            65=>Some("VectorFpShuffle"),
            66=>Some("VectorMove"),
            67=>Some("ScalarFpArithmetic"),
            68=>Some("VectorArithmetic"),
            69=>Some("VectorLogical"),
            70=>Some("VexVectorBlend"),
            71=>Some("VectorBlend"),
            72=>Some("VexVectorBroadcast"),
            73=>Some("VectorBroadcast"),
            74=>Some("VectorFloatBlockTransfer"),
            75=>Some("WideOrganize"),
            76=>Some("WideShift"),
            77=>Some("WideAbsolute"),
            78=>Some("VectorRotate"),
            79=>Some("WideCompare"),
            80=>Some("WideArithmetic"),
            81=>Some("VectorIntersection"),
            82=>Some("VectorConflict"),
            83=>Some("VectorTernaryLogic"),
            84=>Some("VectorBitShuffleMask"),
            85=>Some("VectorPopulation"),
            86=>Some("DoubleWordShift"),
            87=>Some("ByteOrganize"),
            88=>Some("ByteBroadcastGpr"),
            89=>Some("WordOrganize"),
            90=>Some("WordBroadcastGpr"),
            91=>Some("LegacyHalfConvert"),
            92=>Some("MoveHalf"),
            93=>Some("MoveHalfWord"),
            94=>Some("ComplexHalf"),
            95=>Some("FusedHalf"),
            96=>Some("EvexExtension"),
            97=>Some("AvxInteger"),
            98=>Some("ScalarConvert"),
            99=>Some("String"),
            100=>Some("Shift"),
            101=>Some("DoubleShift"),
            102=>Some("Bit"),
            103=>Some("BitScan"),
            104=>Some("Exchange"),
            105=>Some("CompareExchangePair"),
            106=>Some("Fence"),
            107=>Some("BinaryImmediate"),
            108=>Some("Unary"),
            109=>Some("Binary"),
            110=>Some("Lea"),
            111=>Some("ExtendMove"),
            112=>Some("Multiply"),
            113=>Some("MultiplyImmediate"),
            114=>Some("ConditionalMove"),
            115=>Some("SetCondition"),
            116=>Some("PushPop"),
            117=>Some("IncDec"),
            118=>Some("MoveImmediate"),
            119=>Some("Branch"),
            _=>None,
        },
        Architecture::A32=>match id{
            0=>Some("Unknown"),
            1=>Some("Nop"),
            2=>Some("DataRegisterShift"),
            3=>Some("LongMultiply"),
            4=>Some("ExtraMemory"),
            5=>Some("DataRegister"),
            6=>Some("Multiply"),
            7=>Some("MemoryRegister"),
            8=>Some("MemoryWriteback"),
            9=>Some("BlockTransfer"),
            10=>Some("Branch"),
            11=>Some("Exchange"),
            12=>Some("DataImmediate"),
            13=>Some("MemoryImmediate"),
            _=>None,
        },
        Architecture::Thumb=>match id{
            0=>Some("Unknown"),
            1=>Some("Nop"),
            2=>Some("It"),
            3=>Some("WideMove"),
            4=>Some("WideAddSub"),
            5=>Some("ShiftImmediate"),
            6=>Some("AddSub"),
            7=>Some("Alu"),
            8=>Some("HighRegister"),
            9=>Some("MemoryRegister"),
            10=>Some("MemoryImmediate"),
            11=>Some("StackList"),
            12=>Some("BlockTransfer"),
            13=>Some("Branch"),
            14=>Some("Exchange"),
            15=>Some("Immediate"),
            16=>Some("LiteralLoad"),
            17=>Some("MemoryWord"),
            _=>None,
        },
        Architecture::A64=>match id{
            0=>Some("Unknown"),
            1=>Some("Nop"),
            2=>Some("FpBinary"),
            3=>Some("FpUnary"),
            4=>Some("VectorArithmetic"),
            5=>Some("VectorLogical"),
            6=>Some("LogicalImmediate"),
            7=>Some("Bitfield"),
            8=>Some("Extract"),
            9=>Some("AddSubRegister"),
            10=>Some("LogicalRegister"),
            11=>Some("MultiplyAdd"),
            12=>Some("Divide"),
            13=>Some("VariableShift"),
            14=>Some("PcAddress"),
            15=>Some("LiteralLoad"),
            16=>Some("MemoryImmediate"),
            17=>Some("MemoryPair"),
            18=>Some("Branch"),
            19=>Some("Conditional"),
            20=>Some("CompareBranch"),
            21=>Some("TestBranch"),
            22=>Some("RegisterBranch"),
            23=>Some("Return"),
            24=>Some("WideMove"),
            25=>Some("AddSubImmediate"),
            _=>None,
        },
    }
}
fn x86_family(op: x86::Op) -> u16 {
    match op {
        x86::Op::Nop => 1,
        x86::Op::Return => 2,
        x86::Op::Breakpoint => 3,
        x86::Op::Pause => 4,
        x86::Op::CountBits{..} => 5,
        x86::Op::Sse{..} => 6,
        x86::Op::PackedInteger{..} => 7,
        x86::Op::HorizontalFloat{..} => 8,
        x86::Op::ExtendedPacked{..} => 9,
        x86::Op::RoundFloat{..} => 10,
        x86::Op::AvxFloat{..} => 11,
        x86::Op::AvxZero{..} => 12,
        x86::Op::EvexFloat{..} => 13,
        x86::Op::EvexBroadcast{..} => 14,
        x86::Op::EvexInteger{..} => 15,
        x86::Op::VectorMaskConvert{..} => 16,
        x86::Op::VectorMaskTest{..} => 17,
        x86::Op::MaskShift{..} => 18,
        x86::Op::MaskUnpack{..} => 19,
        x86::Op::MaskCompute{..} => 20,
        x86::Op::MaskTest{..} => 21,
        x86::Op::MaskTransfer{..} => 22,
        x86::Op::MaskWord{..} => 23,
        x86::Op::FusedFloat{..} => 24,
        x86::Op::BmiBinary{..} => 25,
        x86::Op::BmiUnary{..} => 26,
        x86::Op::RotateRightImmediate{..} => 27,
        x86::Op::MultiplyUnsignedDouble{..} => 28,
        x86::Op::AddCarryChain{..} => 29,
        x86::Op::CryptoXmm{..} => 30,
        x86::Op::VectorCrypto{..} => 31,
        x86::Op::Galois{..} => 32,
        x86::Op::DotProduct{..} => 33,
        x86::Op::Bf16{..} => 34,
        x86::Op::PackedHalf{..} => 35,
        x86::Op::ControlledHalf{..} => 36,
        x86::Op::ConvertHalf{..} => 37,
        x86::Op::ScalarConvertHalf{..} => 38,
        x86::Op::HalfInteger{..} => 39,
        x86::Op::PackedHalfInteger{..} => 40,
        x86::Op::HalfCompare{..} => 41,
        x86::Op::HalfClass{..} => 42,
        x86::Op::HalfCompareFlags{..} => 43,
        x86::Op::HalfMath{..} => 44,
        x86::Op::BwAggregate{..} => 45,
        x86::Op::BwConvert{..} => 46,
        x86::Op::BwPack{..} => 47,
        x86::Op::BwShift{..} => 48,
        x86::Op::BwCompare{..} => 49,
        x86::Op::VectorCompact{..} => 50,
        x86::Op::DoubleWideShift{..} => 51,
        x86::Op::VectorBlockTransfer{..} => 52,
        x86::Op::VectorFpCompare{..} => 53,
        x86::Op::VectorFpClass{..} => 54,
        x86::Op::VectorFpCompareFlags{..} => 55,
        x86::Op::VectorReduction{..} => 56,
        x86::Op::VectorDecompose{..} => 57,
        x86::Op::VectorRoot{..} => 58,
        x86::Op::VexGather{..} => 59,
        x86::Op::VectorGatherScatter{..} => 60,
        x86::Op::ScalarIntFpConvert{..} => 61,
        x86::Op::VectorIntFpConvert{..} => 62,
        x86::Op::VectorFpConvert{..} => 63,
        x86::Op::VectorFpPermute{..} => 64,
        x86::Op::VectorFpShuffle{..} => 65,
        x86::Op::VectorMove{..} => 66,
        x86::Op::ScalarFpArithmetic{..} => 67,
        x86::Op::VectorArithmetic{..} => 68,
        x86::Op::VectorLogical{..} => 69,
        x86::Op::VexVectorBlend{..} => 70,
        x86::Op::VectorBlend{..} => 71,
        x86::Op::VexVectorBroadcast{..} => 72,
        x86::Op::VectorBroadcast{..} => 73,
        x86::Op::VectorFloatBlockTransfer{..} => 74,
        x86::Op::WideOrganize{..} => 75,
        x86::Op::WideShift{..} => 76,
        x86::Op::WideAbsolute{..} => 77,
        x86::Op::VectorRotate{..} => 78,
        x86::Op::WideCompare{..} => 79,
        x86::Op::WideArithmetic{..} => 80,
        x86::Op::VectorIntersection{..} => 81,
        x86::Op::VectorConflict{..} => 82,
        x86::Op::VectorTernaryLogic{..} => 83,
        x86::Op::VectorBitShuffleMask{..} => 84,
        x86::Op::VectorPopulation{..} => 85,
        x86::Op::DoubleWordShift{..} => 86,
        x86::Op::ByteOrganize{..} => 87,
        x86::Op::ByteBroadcastGpr{..} => 88,
        x86::Op::WordOrganize{..} => 89,
        x86::Op::WordBroadcastGpr{..} => 90,
        x86::Op::LegacyHalfConvert{..} => 91,
        x86::Op::MoveHalf{..} => 92,
        x86::Op::MoveHalfWord{..} => 93,
        x86::Op::ComplexHalf{..} => 94,
        x86::Op::FusedHalf{..} => 95,
        x86::Op::EvexExtension{..} => 96,
        x86::Op::AvxInteger{..} => 97,
        x86::Op::ScalarConvert{..} => 98,
        x86::Op::String{..} => 99,
        x86::Op::Shift{..} => 100,
        x86::Op::DoubleShift{..} => 101,
        x86::Op::Bit{..} => 102,
        x86::Op::BitScan{..} => 103,
        x86::Op::Exchange{..} => 104,
        x86::Op::CompareExchangePair{..} => 105,
        x86::Op::Fence{..} => 106,
        x86::Op::BinaryImmediate{..} => 107,
        x86::Op::Unary{..} => 108,
        x86::Op::Binary{..} => 109,
        x86::Op::Lea{..} => 110,
        x86::Op::ExtendMove{..} => 111,
        x86::Op::Multiply{..} => 112,
        x86::Op::MultiplyImmediate{..} => 113,
        x86::Op::ConditionalMove{..} => 114,
        x86::Op::SetCondition{..} => 115,
        x86::Op::PushPop{..} => 116,
        x86::Op::IncDec{..} => 117,
        x86::Op::MoveImmediate{..} => 118,
        x86::Op::Branch{..} => 119,
    }
}

fn a32_family(op: a32::Op) -> u16 {
    match op {
        a32::Op::Unknown => 0,
        a32::Op::Nop => 1,
        a32::Op::DataRegisterShift{..} => 2,
        a32::Op::LongMultiply{..} => 3,
        a32::Op::ExtraMemory{..} => 4,
        a32::Op::DataRegister{..} => 5,
        a32::Op::Multiply{..} => 6,
        a32::Op::MemoryRegister{..} => 7,
        a32::Op::MemoryWriteback{..} => 8,
        a32::Op::BlockTransfer{..} => 9,
        a32::Op::Branch{..} => 10,
        a32::Op::Exchange{..} => 11,
        a32::Op::DataImmediate{..} => 12,
        a32::Op::MemoryImmediate{..} => 13,
    }
}

fn thumb_family(op: thumb::Op) -> u16 {
    match op {
        thumb::Op::Unknown => 0,
        thumb::Op::Nop => 1,
        thumb::Op::It{..} => 2,
        thumb::Op::WideMove{..} => 3,
        thumb::Op::WideAddSub{..} => 4,
        thumb::Op::ShiftImmediate{..} => 5,
        thumb::Op::AddSub{..} => 6,
        thumb::Op::Alu{..} => 7,
        thumb::Op::HighRegister{..} => 8,
        thumb::Op::MemoryRegister{..} => 9,
        thumb::Op::MemoryImmediate{..} => 10,
        thumb::Op::StackList{..} => 11,
        thumb::Op::BlockTransfer{..} => 12,
        thumb::Op::Branch{..} => 13,
        thumb::Op::Exchange{..} => 14,
        thumb::Op::Immediate{..} => 15,
        thumb::Op::LiteralLoad{..} => 16,
        thumb::Op::MemoryWord{..} => 17,
    }
}

fn a64_family(op: a64::Op) -> u16 {
    match op {
        a64::Op::Unknown => 0,
        a64::Op::Nop => 1,
        a64::Op::FpBinary{..} => 2,
        a64::Op::FpUnary{..} => 3,
        a64::Op::VectorArithmetic{..} => 4,
        a64::Op::VectorLogical{..} => 5,
        a64::Op::LogicalImmediate{..} => 6,
        a64::Op::Bitfield{..} => 7,
        a64::Op::Extract{..} => 8,
        a64::Op::AddSubRegister{..} => 9,
        a64::Op::LogicalRegister{..} => 10,
        a64::Op::MultiplyAdd{..} => 11,
        a64::Op::Divide{..} => 12,
        a64::Op::VariableShift{..} => 13,
        a64::Op::PcAddress{..} => 14,
        a64::Op::LiteralLoad{..} => 15,
        a64::Op::MemoryImmediate{..} => 16,
        a64::Op::MemoryPair{..} => 17,
        a64::Op::Branch{..} => 18,
        a64::Op::Conditional{..} => 19,
        a64::Op::CompareBranch{..} => 20,
        a64::Op::TestBranch{..} => 21,
        a64::Op::RegisterBranch{..} => 22,
        a64::Op::Return{..} => 23,
        a64::Op::WideMove{..} => 24,
        a64::Op::AddSubImmediate{..} => 25,
    }
}

fn arch_id(arch:Architecture)->u8{match arch{
    Architecture::X86=>1,Architecture::X64=>2,Architecture::A32=>3,Architecture::Thumb=>4,Architecture::A64=>5
}}

fn append(out:&mut Vec<u8>,arch:Architecture,pc:u64,input:&[u8],position:&mut usize,
    address:u64,raw:&[u8],family:u16)->Result<(),Error>{
    if family_name(arch,family).is_none()||!(1..=15).contains(&raw.len())||
        (family==0&&matches!(arch,Architecture::X86|Architecture::X64))||
        pc.checked_add(*position as u64)!=Some(address) {
        return Err(Error::Invariant);
    }
    let end=position.checked_add(raw.len()).ok_or(Error::Invariant)?;
    if input.get(*position..end)!=Some(raw){return Err(Error::Invariant);}
    out.extend_from_slice(&address.to_le_bytes());
    out.push(raw.len() as u8);
    out.extend_from_slice(&family.to_le_bytes());
    out.extend_from_slice(raw);
    *position=end;
    if out.len()>MAX_OUTPUT{return Err(Error::Invariant);}
    Ok(())
}

/// NDIM v1, little endian. Complete/partial x86 pages keep their stop;
/// ARM Unknown is an explicit family 0 row, not a decoded operation.
/// ARM decoder errors remain errors; no invented partial pages.
pub fn encode(arch:Architecture,pc:u64,input:&[u8])->Result<Vec<u8>,Error>{
    if input.is_empty()||input.len()>MAX_INPUT{return Err(Error::Length);}
    let page=route::decode(arch,pc,input).map_err(Error::Decode)?;
    let mut out=vec![0;HEADER];
    let mut position=0usize;
    let (stop,consumed,count)=match page{
        Page::X86(p)|Page::X64(p)=>{
            let (stop,offset)=match p.stop{
                x86::Stop::Complete=>(0,p.consumed),
                x86::Stop::Unsupported{offset}=>(1,offset),
                x86::Stop::Truncated{offset}=>(2,offset),
            };
            if offset!=p.consumed{return Err(Error::Invariant);}
            let count=p.instructions.len();
            for i in p.instructions{append(&mut out,arch,pc,input,&mut position,i.address,&i.bytes,x86_family(i.op))?;}
            (stop,p.consumed,count)
        },
        Page::A32(rows)=>{
            let count=rows.len();
            for i in rows{append(&mut out,arch,pc,input,&mut position,u64::from(i.address),&i.word.to_le_bytes(),a32_family(i.op))?;}
            (0,input.len(),count)
        },
        Page::A64(rows)=>{
            let count=rows.len();
            for i in rows{append(&mut out,arch,pc,input,&mut position,i.address,&i.word.to_le_bytes(),a64_family(i.op))?;}
            (0,input.len(),count)
        },
        Page::Thumb(rows)=>{
            let count=rows.len();
            for i in rows{
                let mut raw=[0u8;4];raw[..2].copy_from_slice(&i.first.to_le_bytes());
                let n=if let Some(second)=i.second{raw[2..].copy_from_slice(&second.to_le_bytes());4}else{2};
                append(&mut out,arch,pc,input,&mut position,u64::from(i.address),&raw[..n],thumb_family(i.op))?;
            }
            (0,input.len(),count)
        },
    };
    if consumed!=position||consumed>input.len()||count>consumed||(stop==0)!=(consumed==input.len()){
        return Err(Error::Invariant);
    }
    out[..4].copy_from_slice(b"NDIM");
    out[4]=VERSION;out[5]=arch_id(arch);out[6]=stop; // byte 7 reserved zero
    out[8..12].copy_from_slice(&(consumed as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(count as u32).to_le_bytes());
    Ok(out)
}
