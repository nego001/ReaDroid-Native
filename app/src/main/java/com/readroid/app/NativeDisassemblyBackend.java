package com.readroid.app;

/** Debug opt-in only. No file I/O, fallback guessing or instruction execution. */
final class NativeDisassemblyBackend {
    enum Status { AVAILABLE, DISABLED, UNAVAILABLE, INVALID_REQUEST }
    static final class Result {
        final Status status;
        final InteractiveDisassemblyModel.View view;
        private Result(Status status,InteractiveDisassemblyModel.View view){this.status=status;this.view=view;}
    }
    interface Driver {
        boolean initialize();
        InteractiveDisassemblyModel.View decode(byte[] bytes,int arch,long pc);
    }
    static final class Selector {
        private final Driver driver;
        private boolean ready,failed;
        Selector(Driver driver){this.driver=driver;}
        synchronized Result decode(byte[] bytes,int arch,long pc,boolean enabled){
            if(!enabled)return new Result(Status.DISABLED,null);
            if(bytes==null||bytes.length==0||bytes.length>NativeOperandBridge.MAX_INPUT||arch<1||arch>5)
                return new Result(Status.INVALID_REQUEST,null);
            long end=pc+bytes.length;
            if(Long.compareUnsigned(end,pc)<0||((arch==1||arch==3||arch==4)&&Long.compareUnsigned(end,0x100000000L)>0))
                return new Result(Status.INVALID_REQUEST,null);
            if(failed||Thread.currentThread().isInterrupted())return new Result(Status.UNAVAILABLE,null);
            try{
                if(!ready){
                    if(!driver.initialize()){failed=true;return new Result(Status.UNAVAILABLE,null);}
                    ready=true;
                }
                InteractiveDisassemblyModel.View view=driver.decode(bytes.clone(),arch,pc);
                if(view==null||view.architecture!=arch||view.start!=pc||view.consumed+view.remaining!=bytes.length)
                    throw new IllegalStateException("inconsistent disassembly");
                return new Result(Status.AVAILABLE,view);
            }catch(IllegalArgumentException rejected){
                return new Result(Status.INVALID_REQUEST,null);
            }catch(LinkageError|SecurityException|IllegalStateException failure){
                failed=true;return new Result(Status.UNAVAILABLE,null);
            }
        }
    }
    private static final Selector PROCESS=new Selector(new Driver(){
        public boolean initialize(){
            System.loadLibrary("negrodroid_disassembly");
            return NativeInstructionBridge.abiVersion()==1&&NativeOperandBridge.abiVersion()==1;
        }
        public InteractiveDisassemblyModel.View decode(byte[] bytes,int arch,long pc){
            return InteractiveDisassemblyModel.decode(bytes,arch,pc);
        }
    });
    private NativeDisassemblyBackend(){}
    static Result decode(byte[] bytes,int arch,long pc){
        return PROCESS.decode(bytes,arch,pc,BuildConfig.NATIVE_DISASSEMBLY_ENABLED);
    }
}
