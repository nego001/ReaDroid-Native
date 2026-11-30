package com.readroid.app;
import java.lang.reflect.Method;
import java.util.concurrent.CancellationException;
public final class ExecutablePaginationContract {
    private static void check(boolean b){if(!b)throw new AssertionError("pagination contract");}
    private static void blocked(Runnable f){try{f.run();throw new AssertionError("unexpected navigation");}catch(IllegalStateException expected){}}
    private static byte[] fixture(Class<?> c)throws Exception{
        Method m=c.getDeclaredMethod("fixture");m.setAccessible(true);return (byte[])m.invoke(null);
    }
    public static void main(String[] args)throws Exception{
        System.load(args[0]);
        for(int f=1;f<=2;f++){
            int section=f==1?1:0;
            byte[] raw=fixture(f==1?NativeElfExplorerContract.class:NativePeExplorerContract.class);
            NativeExecutableBridge.Session session=NativeExecutableBridge.open(raw);
            ExecutablePagination p=ExecutablePagination.open(session,f,section,0,7,0);
            check(p.current().relative==0&&!p.canPrevious()&&p.canNext());
            blocked(p::previous);
            check(p.next().relative==7&&p.canPrevious());
            check(p.next().relative==14&&p.historySize()==3);
            check(p.previous().relative==7);
            check(p.next().relative==14&&p.historySize()==3);
            while(p.canNext())p.next();
            check(p.current().remaining==0);blocked(p::next);
            check(p.previous().remaining>0);
            Thread.currentThread().interrupt();
            try{p.next();throw new AssertionError("cancel ignored");}catch(CancellationException expected){}
            finally{Thread.interrupted();}
            check(p.current().remaining>0&&p.canNext());
            raw[513]=0x0f;
            ExecutablePagination partial=ExecutablePagination.open(NativeExecutableBridge.open(raw),f,section,0,2,0);
            check(partial.current().view.stop==DisassemblyViewerModel.Stop.TRUNCATED&&!partial.canNext());
            blocked(partial::next);
        }
        byte[] raw=fixture(NativePeExplorerContract.class);
        ExecutablePagination bounded=ExecutablePagination.open(NativeExecutableBridge.open(raw),2,0,0,1,0);
        for(int i=1;i<=140;i++)check(bounded.next().relative==i);
        check(bounded.historySize()==128);
        for(int i=0;i<127;i++)bounded.previous();
        check(bounded.current().relative==13&&!bounded.canPrevious());blocked(bounded::previous);
        check(bounded.next().relative==14&&bounded.historySize()==2);
        System.out.println("NDUC_PAGINATION_HOST_PASS both_formats bounded_history exact_offsets partial_stop cancellation");
    }
}
