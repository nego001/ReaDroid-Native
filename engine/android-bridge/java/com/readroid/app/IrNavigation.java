package com.readroid.app;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Explicit links within the same NDIR window; expression IDs are row- and arena-local. */
final class IrNavigation {
    static final class Link {
        final String label;
        final int mode,owner,start;
        private Link(String label,int mode,int owner,int start){this.label=label;this.mode=mode;this.owner=owner;this.start=start;}
    }
    private IrNavigation(){}
    private static void add(List<Link> links,String label,int mode,int owner,int start){
        if(owner<0||start<0) return;
        for(Link link:links)if(link.mode==mode&&link.owner==owner&&link.start==start)return;
        links.add(new Link(label,mode,owner,start));
    }
    private static void definition(List<Link> links,int id){
        if(id==NativeIrBridge.NONE)return;
        add(links,"Definição SSA #"+id,2,0,id);
        add(links,"Bits conhecidos de SSA #"+id,8,0,id);
    }
    private static void row(List<Link> links,int row){
        add(links,"Instrução #"+row,1,0,row);
        add(links,"Expressões originais da instrução #"+row,5,row,0);
        add(links,"Expressões simplificadas da instrução #"+row,6,row,0);
        add(links,"Dependências da instrução #"+row,4,row,0);
    }
    static List<Link> links(NativeIrBridge.Page page,int index){
        if(index<0||index>=page.records.size())throw new IllegalArgumentException("record index");
        NativeIrBridge.Record r=page.records.get(index);
        int id=r.field(0),k=r.field(1),d=r.field(2),x=r.field(3),y=r.field(4),z=r.field(5);
        List<Link> links=new ArrayList<>();
        switch(page.mode){
            case 1:
                row(links,id);definition(links,x);
                add(links,"Transformações da instrução #"+id,7,id,0);break;
            case 2:
                add(links,"Bits conhecidos de SSA #"+id,8,0,id);
                if(d==1)add(links,"Entradas Phi #"+id,3,id,0);
                if(d==2){
                    add(links,"Expressão de escrita %"+y,5,x,y);definition(links,z);
                }
                if(d==2||d==3)row(links,x);
                break;
            case 3:
                definition(links,page.owner);
                if(k==1)definition(links,x);
                break;
            case 4:
                definition(links,d);row(links,page.owner);break;
            case 5:case 6:
                row(links,page.owner);
                for(int target:new int[]{x,y,z})
                    if(target!=NativeIrBridge.NONE)add(links,"Operando %"+target,page.mode,page.owner,target);
                if(k==1)add(links,"Entrada SSA slot "+r.field(6),4,page.owner,r.field(6));
                if(page.mode==5)add(links,"Transformação de %"+id,7,page.owner,id);
                break;
            case 7:
                add(links,"Expressão original %"+id,5,page.owner,id);
                add(links,"Expressão simplificada %"+k,6,page.owner,k);break;
            case 8:
                add(links,"Definição SSA #"+id,2,0,id);break;
            default:throw new IllegalArgumentException("mode");
        }
        return Collections.unmodifiableList(links);
    }
}
