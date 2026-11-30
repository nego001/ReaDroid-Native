package com.readroid.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Read-only NDIM v1 presentation model; family names are not mnemonics. */
final class DisassemblyViewerModel {
    private DisassemblyViewerModel() {}
    private static final String[][] FAMILIES = {
        {"", "Nop", "Return", "Breakpoint", "Pause", "CountBits", "Sse", "PackedInteger", "HorizontalFloat", "ExtendedPacked", "RoundFloat", "AvxFloat", "AvxZero", "EvexFloat", "EvexBroadcast", "EvexInteger", "VectorMaskConvert", "VectorMaskTest", "MaskShift", "MaskUnpack", "MaskCompute", "MaskTest", "MaskTransfer", "MaskWord", "FusedFloat", "BmiBinary", "BmiUnary", "RotateRightImmediate", "MultiplyUnsignedDouble", "AddCarryChain", "CryptoXmm", "VectorCrypto", "Galois", "DotProduct", "Bf16", "PackedHalf", "ControlledHalf", "ConvertHalf", "ScalarConvertHalf", "HalfInteger", "PackedHalfInteger", "HalfCompare", "HalfClass", "HalfCompareFlags", "HalfMath", "BwAggregate", "BwConvert", "BwPack", "BwShift", "BwCompare", "VectorCompact", "DoubleWideShift", "VectorBlockTransfer", "VectorFpCompare", "VectorFpClass", "VectorFpCompareFlags", "VectorReduction", "VectorDecompose", "VectorRoot", "VexGather", "VectorGatherScatter", "ScalarIntFpConvert", "VectorIntFpConvert", "VectorFpConvert", "VectorFpPermute", "VectorFpShuffle", "VectorMove", "ScalarFpArithmetic", "VectorArithmetic", "VectorLogical", "VexVectorBlend", "VectorBlend", "VexVectorBroadcast", "VectorBroadcast", "VectorFloatBlockTransfer", "WideOrganize", "WideShift", "WideAbsolute", "VectorRotate", "WideCompare", "WideArithmetic", "VectorIntersection", "VectorConflict", "VectorTernaryLogic", "VectorBitShuffleMask", "VectorPopulation", "DoubleWordShift", "ByteOrganize", "ByteBroadcastGpr", "WordOrganize", "WordBroadcastGpr", "LegacyHalfConvert", "MoveHalf", "MoveHalfWord", "ComplexHalf", "FusedHalf", "EvexExtension", "AvxInteger", "ScalarConvert", "String", "Shift", "DoubleShift", "Bit", "BitScan", "Exchange", "CompareExchangePair", "Fence", "BinaryImmediate", "Unary", "Binary", "Lea", "ExtendMove", "Multiply", "MultiplyImmediate", "ConditionalMove", "SetCondition", "PushPop", "IncDec", "MoveImmediate", "Branch"},
        {"Unknown", "Nop", "DataRegisterShift", "LongMultiply", "ExtraMemory", "DataRegister", "Multiply", "MemoryRegister", "MemoryWriteback", "BlockTransfer", "Branch", "Exchange", "DataImmediate", "MemoryImmediate"},
        {"Unknown", "Nop", "It", "WideMove", "WideAddSub", "ShiftImmediate", "AddSub", "Alu", "HighRegister", "MemoryRegister", "MemoryImmediate", "StackList", "BlockTransfer", "Branch", "Exchange", "Immediate", "LiteralLoad", "MemoryWord"},
        {"Unknown", "Nop", "FpBinary", "FpUnary", "VectorArithmetic", "VectorLogical", "LogicalImmediate", "Bitfield", "Extract", "AddSubRegister", "LogicalRegister", "MultiplyAdd", "Divide", "VariableShift", "PcAddress", "LiteralLoad", "MemoryImmediate", "MemoryPair", "Branch", "Conditional", "CompareBranch", "TestBranch", "RegisterBranch", "Return", "WideMove", "AddSubImmediate"}
    };
    enum Stop { COMPLETE, UNSUPPORTED, TRUNCATED }
    static final class Line {
        final long address;
        final int offset, length, familyId;
        final String addressText, bytesText, familyLabel;
        final boolean unknown;
        private Line(long address,int offset,int length,int familyId,String addressText,String bytesText,String familyLabel) {
            this.address=address;this.offset=offset;this.length=length;this.familyId=familyId;
            this.addressText=addressText;this.bytesText=bytesText;this.familyLabel=familyLabel;
            this.unknown=familyId==0;
        }
    }
    static final class View {
        final int architecture, consumed, remaining;
        final long start;
        final Stop stop;
        final List<Line> lines;
        private View(int architecture,long start,int consumed,int remaining,Stop stop,List<Line> lines) {
            this.architecture=architecture;this.start=start;this.consumed=consumed;
            this.remaining=remaining;this.stop=stop;
            this.lines=Collections.unmodifiableList(new ArrayList<>(lines));
        }
    }
    static String familyLabel(int arch,int family) {
        if(arch<1||arch>5)throw new IllegalArgumentException("invalid architecture");
        String[] registry=FAMILIES[arch<=2?0:arch-2];
        if(family<0||family>=registry.length||registry[family].isEmpty())throw new IllegalArgumentException("invalid family");
        return registry[family];
    }
    private static String hexBytes(byte[] bytes) {
        final char[] digits="0123456789ABCDEF".toCharArray();
        StringBuilder out=new StringBuilder(bytes.length*3-1);
        for(byte value:bytes) {
            if(out.length()>0)out.append(' ');
            int v=value&255;out.append(digits[v>>>4]).append(digits[v&15]);
        }
        return out.toString();
    }
    static View decode(byte[] bytes,int arch,long pc) {
        NativeInstructionBridge.Page page=NativeInstructionBridge.decode(bytes,arch,pc);
        List<Line> lines=new ArrayList<>(page.rows.size());
        int offset=0;
        for(NativeInstructionBridge.Row row:page.rows) {
            byte[] raw=row.bytes();
            lines.add(new Line(row.address,offset,raw.length,row.family,
                String.format(Locale.ROOT,arch==2||arch==5?"%016X":"%08X",row.address),
                hexBytes(raw),familyLabel(arch,row.family)));
            offset+=raw.length;
        }
        if(offset!=page.consumed)throw new IllegalStateException("inconsistent page");
        return new View(arch,pc,page.consumed,bytes.length-page.consumed,Stop.values()[page.stop],lines);
    }
}
