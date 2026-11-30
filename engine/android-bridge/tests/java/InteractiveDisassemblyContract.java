package com.readroid.app;
import java.util.Arrays;
import java.util.Locale;
public final class InteractiveDisassemblyContract {
    private static void check(boolean b){if(!b)throw new AssertionError("interactive viewer contract");}
    private static byte[] bytes(int... v){byte[] b=new byte[v.length];for(int i=0;i<v.length;i++)b[i]=(byte)v[i];return b;}
    private static InteractiveDisassemblyModel.View view(int arch,long pc,int... v){return InteractiveDisassemblyModel.decode(bytes(v),arch,pc);}
    public static void main(String[] args){
        System.load(args[0]);
        Locale original=Locale.getDefault();
        try{
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            InteractiveDisassemblyModel.View p=view(2,0x1000,0x90,0x48,0x83,0xc0,0xff,0xc3,0x0f);
            check(p.lines.size()==3&&p.consumed==6&&p.remaining==1&&p.stop==DisassemblyViewerModel.Stop.TRUNCATED);
            check(p.lines.get(1).addressText.equals("0000000000001001"));
            check(p.lines.get(1).bytesText.equals("48 83 C0 FF"));
            check(p.lines.get(1).operands.equals(Arrays.asList("rax","#0xFFFFFFFFFFFFFFFF (raw 0xFF, 8 bits)")));
            check(p.find(0x1001).getAsInt()==1&&p.findOffset(5).getAsInt()==2);
            check(!p.findOffset(2).isPresent()&&!p.findOffset(6).isPresent()&&!p.find(0x1007).isPresent());
            check(p.next(0).getAsInt()==1&&p.previous(2).getAsInt()==1&&!p.previous(0).isPresent()&&!p.next(2).isPresent());
            check(!p.next(-1).isPresent()&&!p.previous(Integer.MAX_VALUE).isPresent());
            try{p.lines.clear();throw new AssertionError("mutable lines");}catch(UnsupportedOperationException expected){}
            try{p.lines.get(1).operands.clear();throw new AssertionError("mutable operands");}catch(UnsupportedOperationException expected){}
        }finally{Locale.setDefault(original);}
        check(view(1,0,0x90).lines.get(0).addressText.equals("00000000"));
        check(view(3,0,0,0xf0,0x20,0xe3).lines.get(0).coverage==InteractiveDisassemblyModel.Coverage.EXPLICIT);
        check(view(4,0,0x2a,0x21).lines.get(0).operands.get(0).equals("r1"));
        check(view(5,0,0xff,7,0,0xf1).lines.get(0).operands.subList(0,2).equals(Arrays.asList("xzr","sp")));
        check(view(2,0,0x62,0x01,0x0c,0xc7,0x58,0xfd).lines.get(0).operands.get(0).equals("zmm31 {k7}{z}"));
        check(view(2,0,0x64,0x48,0x8b,0x43,0xf8).lines.get(0).operands.get(1).equals("64-bit fs:[rbx - 0x8]"));
        check(view(2,0,0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f).lines.get(0).coverage==InteractiveDisassemblyModel.Coverage.NOT_PROJECTED);
        check(view(5,0,255,255,255,255).lines.get(0).coverage==InteractiveDisassemblyModel.Coverage.UNKNOWN);
        InteractiveDisassemblyModel.View high=view(2,Long.MAX_VALUE,0x90,0x90,0x90);
        check(high.find(Long.MIN_VALUE).getAsInt()==1&&high.find(Long.MIN_VALUE+1).getAsInt()==2);
        check(!high.find(-1).isPresent());
        check(!view(2,0,0x0f).next(0).isPresent());
        byte[] full=new byte[4096];Arrays.fill(full,(byte)0x90);
        InteractiveDisassemblyModel.View max=InteractiveDisassemblyModel.decode(full,2,0);
        check(max.lines.size()==4096&&max.findOffset(4095).getAsInt()==4095);
        System.out.println("NDOP_INTERACTIVE_VIEWER_PASS five_modes operand_labels unsigned_navigation exact_boundaries immutable max_page");
    }
}
