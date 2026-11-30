package com.readroid.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;

/** Search only an immutable verified instruction page, never a file or memory. */
final class InstructionSearchModel {
    private InstructionSearchModel(){}
    static final int MAX_QUERY=256;
    enum Mode { ADDRESS, OFFSET, FAMILY, OPERAND, HEX, COVERAGE }
    static final class Result {
        final Mode mode;
        final List<Integer> indices;
        private Result(Mode mode,List<Integer> indices){
            this.mode=mode;this.indices=Collections.unmodifiableList(new ArrayList<>(indices));
        }
        /** Strictly after/before current row; no implicit wrapping. */
        OptionalInt next(int row){
            int lo=0,hi=indices.size();
            while(lo<hi){int m=lo+(hi-lo)/2;if(indices.get(m)<=row)lo=m+1;else hi=m;}
            return lo<indices.size()?OptionalInt.of(indices.get(lo)):OptionalInt.empty();
        }
        OptionalInt previous(int row){
            int lo=0,hi=indices.size();
            while(lo<hi){int m=lo+(hi-lo)/2;if(indices.get(m)<row)lo=m+1;else hi=m;}
            return lo>0?OptionalInt.of(indices.get(lo-1)):OptionalInt.empty();
        }
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("invalid instruction search query");}
    private static String query(String input){
        if(input==null||input.length()>MAX_QUERY)throw invalid();
        String q=input.trim();
        if(q.isEmpty())throw invalid();
        return q;
    }
    private static boolean digit(char c,int radix){
        return c>='0'&&c<='9'&&c-'0'<radix||radix==16&&(c>='a'&&c<='f'||c>='A'&&c<='F');
    }
    private static long number(String q,int radix,int maxDigits){
        if(q.isEmpty()||q.length()>maxDigits)throw invalid();
        for(int i=0;i<q.length();i++)if(!digit(q.charAt(i),radix))throw invalid();
        try{return Long.parseUnsignedLong(q,radix);}catch(NumberFormatException e){throw invalid();}
    }
    private static String stripPrefix(String q){return q.startsWith("0x")||q.startsWith("0X")?q.substring(2):q;}
    /** Compact pairs or pairs separated by ASCII spaces; maximum instruction width. */
    private static String hexPattern(String q){
        String[] tokens=q.split(" +",-1);
        StringBuilder b=new StringBuilder();
        for(String token:tokens){
            if(token.isEmpty()||token.length()%2!=0||tokens.length>1&&token.length()!=2)throw invalid();
            for(int i=0;i<token.length();i++)if(!digit(token.charAt(i),16))throw invalid();
            b.append(token);
        }
        if(b.length()==0||b.length()>30)throw invalid();
        return b.toString().toUpperCase(Locale.ROOT);
    }
    private static boolean containsBytes(String text,String pattern){
        String compact=text.replace(" ","");
        for(int i=0;i+pattern.length()<=compact.length();i+=2)
            if(compact.startsWith(pattern,i))return true;
        return false;
    }
    static Result search(InteractiveDisassemblyModel.View page,Mode mode,String input){
        if(page==null||mode==null)throw invalid();
        String q=query(input);
        List<Integer> matches=new ArrayList<>();
        if(mode==Mode.ADDRESS){
            long addr=number(stripPrefix(q),16,16);
            if(page.architecture!=2&&page.architecture!=5&&Long.compareUnsigned(addr,0xffffffffL)>0)throw invalid();
            page.find(addr).ifPresent(matches::add);
        }else if(mode==Mode.OFFSET){
            boolean hex=q.startsWith("0x")||q.startsWith("0X");
            long off=number(stripPrefix(q),hex?16:10,hex?8:10);
            if(Long.compareUnsigned(off,Integer.MAX_VALUE)>0)throw invalid();
            page.findOffset((int)off).ifPresent(matches::add);
        }else{
            String term=mode==Mode.HEX?hexPattern(q):q.toLowerCase(Locale.ROOT);
            InteractiveDisassemblyModel.Coverage coverage=null;
            if(mode==Mode.COVERAGE){
                try{coverage=InteractiveDisassemblyModel.Coverage.valueOf(q.toUpperCase(Locale.ROOT));}
                catch(IllegalArgumentException e){throw invalid();}
            }
            for(int i=0;i<page.lines.size();i++){
                InteractiveDisassemblyModel.Line line=page.lines.get(i);
                boolean hit=false;
                switch(mode){
                    case FAMILY:hit=line.family.toLowerCase(Locale.ROOT).contains(term);break;
                    case OPERAND:
                        for(String label:line.operands)if(label.toLowerCase(Locale.ROOT).contains(term)){hit=true;break;}
                        break;
                    case HEX:hit=containsBytes(line.bytesText,term);break;
                    case COVERAGE:hit=line.coverage==coverage;break;
                    default:throw invalid();
                }
                if(hit)matches.add(i);
            }
        }
        return new Result(mode,matches);
    }
}
