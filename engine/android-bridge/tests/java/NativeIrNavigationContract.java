package com.readroid.app;
import java.util.List;
public final class NativeIrNavigationContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDIR navigation");}
    private static IrNavigation.Link find(NativeIrBridge.Page p,int index,int mode,int owner,int start){
        for(IrNavigation.Link l:IrNavigation.links(p,index))if(l.mode==mode&&l.owner==owner&&l.start==start)return l;
        throw new AssertionError("missing link "+mode+"/"+owner+"/"+start);
    }
    private static NativeIrBridge.Page follow(NativeIrBridge.Session s,IrNavigation.Link l){
        NativeIrBridge.Page p=s.page(l.mode,l.owner,l.start,64);
        check(p.mode==l.mode&&p.owner==l.owner&&p.start==l.start);
        return p;
    }
    public static void main(String[] args){
        System.load(args[0]);
        byte[] raw={(byte)0xb8,42,0,0,0,0x48,(byte)0x89,(byte)0xc1};
        NativeIrBridge.Session s=NativeIrBridge.open(raw,2,0x1000);
        NativeIrBridge.Page rows=s.page(1,0,0,64);
        int first=rows.records.get(0).field(3),second=rows.records.get(1).field(3);
        NativeIrBridge.Page defs=follow(s,find(rows,1,2,0,second));
        check(defs.records.get(0).field(0)==second);
        NativeIrBridge.Page expr=follow(s,find(defs,0,5,1,defs.records.get(0).field(4)));
        NativeIrBridge.Page deps=follow(s,find(expr,0,4,1,0));
        check(deps.records.get(0).field(2)==first);
        NativeIrBridge.Page source=follow(s,find(deps,0,2,0,first));
        check(source.records.get(0).field(3)==0);
        NativeIrBridge.Page facts=follow(s,find(source,0,8,0,first));
        check(facts.records.get(0).word(1)==42);
        check(follow(s,find(facts,0,2,0,first)).records.get(0).field(0)==first);
        NativeIrBridge.Page map=follow(s,find(expr,0,7,1,0));
        check(follow(s,find(map,0,6,1,map.records.get(0).field(1))).records.get(0).field(1)==1);
        NativeIrBridge.Page entry=s.page(2,0,0,1);
        NativeIrBridge.Page phi=follow(s,find(entry,0,3,0,0));
        check(phi.records.get(0).field(1)==0);
        for(IrNavigation.Link link:IrNavigation.links(phi,0))check(link.start>=0);
        try{IrNavigation.links(rows,0).clear();throw new AssertionError("mutable links");}catch(UnsupportedOperationException expected){}
        try{IrNavigation.links(rows,-1);throw new AssertionError("bad index");}catch(IllegalArgumentException expected){}
        System.out.println("NDIR_NAVIGATION_PASS row_to_ssa_to_expression_to_input_to_definition_to_fact rewrite phi");
    }
}
