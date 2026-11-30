package com.readroid.app;
import java.lang.reflect.Method;
import java.util.concurrent.CancellationException;

public final class CrossWindowSearchContract {
    private static void check(boolean b){if(!b)throw new AssertionError("cross-window search contract");}
    private static void invalid(Runnable f){try{f.run();throw new AssertionError("accepted invalid search");}catch(IllegalArgumentException expected){}}
    private static byte[] fixture(Class<?> c)throws Exception{
        Method m=c.getDeclaredMethod("fixture");m.setAccessible(true);return (byte[])m.invoke(null);
    }
    public static void main(String[] args)throws Exception{
        System.load(args[0]);
        for(int format=1;format<=2;format++){
            final int f=format,section=f==1?1:0;
            byte[] raw=fixture(f==1?NativeElfExplorerContract.class:NativePeExplorerContract.class);
            NativeExecutableBridge.Session s=NativeExecutableBridge.open(raw);
            long va=f==1?0x1000L:0x140001000L;
            int size=f==1?32:512;
            CrossWindowInstructionSearch.Result all=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,4096,512);
            check(all.stop==CrossWindowInstructionSearch.Stop.SECTION_END&&all.matches.size()==size&&all.decodedBytes==size);
            check(all.windows==size/8&&all.requestedBytes==size);
            for(int i=0;i<size;i++){
                CrossWindowInstructionSearch.Match m=all.matches.get(i);
                check(m.address==va+i&&m.sectionOffset==i&&m.fileOffset==512+i&&m.windowOffset==i/8*8&&m.windowLength==8&&m.rowIndex==i%8&&m.length==1);
            }
            try{all.matches.clear();throw new AssertionError("mutable matches");}catch(UnsupportedOperationException expected){}
            CrossWindowInstructionSearch.Result offset=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.OFFSET,"0x11",64,4096,512);
            check(offset.matches.size()==1&&offset.matches.get(0).sectionOffset==17);
            CrossWindowInstructionSearch.Result address=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.ADDRESS,Long.toHexString(va+17),64,4096,512);
            check(address.matches.size()==1&&address.matches.get(0).address==va+17);
            CrossWindowInstructionSearch.Result noCross=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.HEX,"90 90",64,4096,512);
            check(noCross.matches.isEmpty()&&noCross.stop==CrossWindowInstructionSearch.Stop.SECTION_END);
            CrossWindowInstructionSearch.Result windowLimit=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",2,4096,512);
            check(windowLimit.stop==CrossWindowInstructionSearch.Stop.WINDOW_LIMIT&&windowLimit.matches.size()==16);
            CrossWindowInstructionSearch.Result byteLimit=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,13,512);
            check(byteLimit.stop==CrossWindowInstructionSearch.Stop.BYTE_LIMIT&&byteLimit.requestedBytes==13&&byteLimit.matches.size()==13);
            CrossWindowInstructionSearch.Result matchLimit=CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,4096,3);
            check(matchLimit.stop==CrossWindowInstructionSearch.Stop.MATCH_LIMIT&&matchLimit.matches.size()==3);
            invalid(()->CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.OFFSET,"-1",64,4096,512));
            invalid(()->CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",65,4096,512));
            raw[519]=0x0f;
            CrossWindowInstructionSearch.Result partial=CrossWindowInstructionSearch.search(NativeExecutableBridge.open(raw),f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,4096,512);
            check(partial.stop==CrossWindowInstructionSearch.Stop.PARTIAL&&partial.matches.size()==7&&partial.decodedBytes==7&&partial.windows==1);
            ExecutablePagination p=ExecutablePagination.open(s,f,section,0,8,0);
            CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,4096,512);
            check(p.current().relative==0&&p.historySize()==1);
            CrossWindowInstructionSearch.Result hits=p.search(InstructionSearchModel.Mode.OFFSET,"17");
            check(hits.matches.size()==1&&hits.matches.get(0).rowIndex==1);
            ExecutablePagination target=p.openMatch(hits.matches.get(0));
            check(target.current().relative==16&&target.historySize()==1);
            check(target.current().view.lines.get(1).address==va+17);
            check(p.current().relative==0&&p.historySize()==1);
            p.next();
            check(p.search(InstructionSearchModel.Mode.OFFSET,"1").matches.isEmpty());
            Thread.currentThread().interrupt();
            try{CrossWindowInstructionSearch.search(s,f,section,0,8,0,InstructionSearchModel.Mode.FAMILY,"nop",64,4096,512);throw new AssertionError("cancel ignored");}
            catch(CancellationException expected){}finally{Thread.interrupted();}
        }
        System.out.println("NDUC_CROSS_WINDOW_SEARCH_PASS both_formats section_offsets bounded_windows bounded_bytes bounded_matches partial_stop cancellation independent_history");
    }
}
