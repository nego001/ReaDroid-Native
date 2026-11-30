package com.readroid.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;

/** Immutable combined instruction page. Navigation only within decoded rows. */
final class InteractiveDisassemblyModel {
    private InteractiveDisassemblyModel(){}
    enum Coverage { EXPLICIT, UNKNOWN, NOT_PROJECTED }
    static final class Line {
        final long address;
        final int offset,length,familyId;
        final String addressText,bytesText,family;
        final Coverage coverage;
        final List<String> operands;
        private Line(int arch,NativeInstructionBridge.Row meta,NativeOperandBridge.Row row){
            address=row.address;offset=row.offset;length=row.length;familyId=meta.family;
            addressText=String.format(Locale.ROOT,arch==2||arch==5?"%016X":"%08X",address);
            byte[] raw=meta.bytes();StringBuilder b=new StringBuilder();
            for(byte value:raw){if(b.length()!=0)b.append(' ');b.append(String.format(Locale.ROOT,"%02X",value&255));}
            bytesText=b.toString();family=DisassemblyViewerModel.familyLabel(arch,meta.family);
            coverage=Coverage.values()[row.state];operands=OperandPresentation.labels(row);
        }
    }
    static final class View {
        final int architecture,consumed,remaining;
        final long start;
        final DisassemblyViewerModel.Stop stop;
        final List<Line> lines;
        private View(NativeInstructionBridge.Page meta,NativeOperandBridge.Page operands,long start,int size){
            NativeOperandBridge.verify(operands,meta);
            architecture=meta.architecture;consumed=meta.consumed;remaining=size-consumed;this.start=start;
            stop=DisassemblyViewerModel.Stop.values()[meta.stop];
            List<Line> rows=new ArrayList<>(meta.rows.size());
            for(int i=0;i<meta.rows.size();i++)rows.add(new Line(architecture,meta.rows.get(i),operands.rows.get(i)));
            lines=Collections.unmodifiableList(rows);
        }
        OptionalInt next(int index){return index>=0&&index<lines.size()-1?OptionalInt.of(index+1):OptionalInt.empty();}
        OptionalInt previous(int index){return index>0&&index<lines.size()?OptionalInt.of(index-1):OptionalInt.empty();}
        /** Exact unsigned address lookup; never guesses an instruction boundary. */
        OptionalInt find(long address){
            int lo=0,hi=lines.size()-1;
            while(lo<=hi){int mid=lo+(hi-lo)/2;int cmp=Long.compareUnsigned(lines.get(mid).address,address);
                if(cmp==0)return OptionalInt.of(mid);if(cmp<0)lo=mid+1;else hi=mid-1;
            }
            return OptionalInt.empty();
        }
        /** Offset lookup rejects bytes inside an instruction and unconsumed tail. */
        OptionalInt findOffset(int offset){
            if(offset<0||offset>=consumed)return OptionalInt.empty();
            return find(start+offset);
        }
    }
    static View fromWire(byte[] raw,int arch,long pc,byte[] ndim,byte[] ndop){
        return new View(NativeInstructionBridge.parse(ndim,raw,arch,pc),NativeOperandBridge.parse(ndop,raw,arch,pc),pc,raw.length);
    }
    static View decode(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>NativeOperandBridge.MAX_INPUT)
            throw new IllegalArgumentException("invalid viewer request");
        byte[] snapshot=input.clone();
        NativeInstructionBridge.Page m=NativeInstructionBridge.decode(snapshot,arch,pc);
        NativeOperandBridge.Page p=NativeOperandBridge.decode(snapshot,arch,pc);
        return new View(m,p,pc,snapshot.length);
    }
}
