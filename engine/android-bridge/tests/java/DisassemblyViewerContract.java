package com.readroid.app;
import java.util.Arrays;
import java.util.Locale;
public final class DisassemblyViewerContract {
    private static void check(boolean ok){if(!ok)throw new AssertionError("viewer contract");}
    private static byte[] b(int... v){byte[] a=new byte[v.length];for(int i=0;i<v.length;i++)a[i]=(byte)v[i];return a;}
    private static DisassemblyViewerModel.View view(int arch,long pc,int... v){return DisassemblyViewerModel.decode(b(v),arch,pc);}
    public static void main(String[] args){
        System.load(args[0]);
        Locale original=Locale.getDefault();
        try {
            Locale.setDefault(new Locale("tr","TR"));
            for(int arch=1;arch<=2;arch++){
                DisassemblyViewerModel.View v=view(arch,0x1000,0x90,0xc3);
                check(v.stop==DisassemblyViewerModel.Stop.COMPLETE&&v.consumed==2&&v.remaining==0&&v.lines.size()==2);
                check(v.lines.get(0).addressText.equals(arch==1?"00001000":"0000000000001000"));
                check(v.lines.get(0).familyLabel.equals("Nop")&&v.lines.get(1).familyLabel.equals("Return"));
                check(v.lines.get(1).offset==1&&v.lines.get(1).bytesText.equals("C3"));
                try{v.lines.clear();throw new AssertionError("mutable");}catch(UnsupportedOperationException expected){}
            }
        } finally {Locale.setDefault(original);}
        DisassemblyViewerModel.View trunc=view(2,0,0x90,0x0f);
        check(trunc.stop==DisassemblyViewerModel.Stop.TRUNCATED&&trunc.remaining==1&&trunc.lines.size()==1);
        check(view(2,0,0x0f).lines.isEmpty());
        DisassemblyViewerModel.View unsupported=view(2,0,0x90,0x66,0x66);
        check(unsupported.stop==DisassemblyViewerModel.Stop.UNSUPPORTED&&unsupported.remaining==2);
        for(int arch:new int[]{3,5}){
            DisassemblyViewerModel.View unknown=view(arch,0,255,255,255,255);
            check(unknown.lines.get(0).unknown&&unknown.lines.get(0).familyLabel.equals("Unknown"));
        }
        DisassemblyViewerModel.View thumb=view(4,0,0,0xbf,0,0xf0,0,0xf8);
        check(thumb.lines.size()==2&&thumb.lines.get(1).offset==2&&thumb.lines.get(1).length==4);
        check(thumb.lines.get(1).familyLabel.equals("Branch")&&thumb.lines.get(1).bytesText.equals("00 F0 00 F8"));
        check(view(2,-2L,0x90).lines.get(0).addressText.equals("FFFFFFFFFFFFFFFE"));
        byte[] full=new byte[4096];Arrays.fill(full,(byte)0x90);
        DisassemblyViewerModel.View max=DisassemblyViewerModel.decode(full,2,0);
        check(max.lines.size()==4096&&max.lines.get(4095).offset==4095);
        Arrays.fill(full,(byte)0);
        check(max.lines.get(0).bytesText.equals("90"));
        System.out.println("NDIM_VIEWER_V1_PASS five_modes complete unsupported truncated unknown mixed_width unsigned immutable max_page");
    }
}
