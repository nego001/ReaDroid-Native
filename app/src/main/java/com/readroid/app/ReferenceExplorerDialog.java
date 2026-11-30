package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.widget.*;
import android.view.View;
import android.view.ViewGroup;
import android.text.InputFilter;
import java.util.function.BooleanSupplier;

/** Queries only the immutable current executable window. Never follows an
 * unresolved reference or treats a literal memory address as executable code. */
final class ReferenceExplorerDialog {
    static final int PAGE_SIZE=64;
    interface Query {void search(AlertDialog owner,int mode,int segment,long key,int start);}
    interface Navigate {void open(AlertDialog owner,int row);}
    private ReferenceExplorerDialog(){}
    static String kind(int k){return new String[]{"","Salto","Chamada","Materialização de endereço","Memória literal","Operando relativo ao IP"}[k];}
    static String target(NativeReferenceBridge.Reference r){
        switch(r.targetKind){
            case 1:return OperandPresentation.hex(r.target);
            case 2:return new String[]{"","ES","CS","SS","DS","FS","GS"}[r.segment]+":"+OperandPresentation.hex(r.target)+" (base não resolvida)";
            case 3:return "Overflow";
            default:return "Indireto não resolvido";
        }
    }
    static String location(int n){return new String[]{"","Limite de instrução","Interior de instrução","Cauda não decodificada","Fora da janela","Não resolvido"}[n];}
    static long hex(String text){
        String s=text.trim();if(s.startsWith("0x")||s.startsWith("0X"))s=s.substring(2);
        if(!s.matches("[0-9a-fA-F]{1,16}"))throw new IllegalArgumentException("endereço");
        return Long.parseUnsignedLong(s,16);
    }
    static long key(int mode,String value){
        if(mode<1||mode>6)throw new IllegalArgumentException("modo");
        if(mode>=5)return 0;
        if(mode==2){String s=value.trim();if(!s.matches("[0-9]{1,4}"))throw new IllegalArgumentException("linha");
            int n=Integer.parseInt(s);if(n>=4096)throw new IllegalArgumentException("linha");return n;}
        return hex(value);
    }
    static AlertDialog show(Activity activity,InteractiveDisassemblyModel.View view,NativeReferenceBridge.Page page,int originalRow,BooleanSupplier current,Query query,Navigate navigate){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!current.getAsBoolean())return null;
        if(page.pc!=view.start||page.architecture!=view.architecture||page.consumed!=view.consumed||page.requested!=view.consumed+view.remaining||page.stop!=view.stop.ordinal())
            throw new IllegalArgumentException("reference window mismatch");
        for(NativeReferenceBridge.Reference ref:page.references){
            if(ref.row<0||ref.row>=view.lines.size())throw new IllegalArgumentException("reference row mismatch");
            InteractiveDisassemblyModel.Line line=view.lines.get(ref.row);
            if(ref.address!=line.address||ref.offset!=line.offset||ref.length!=line.length)throw new IllegalArgumentException("reference coordinates mismatch");
        }
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText("Somente leitura • Referências da janela atual\n"+page.total+" resultados • "+page.allReferences+" referências explícitas na janela\n"
            +page.consumed+"/"+page.requested+" bytes decodificados • "+view.stop+"\n"
            +"Cobertura: "+page.unknownRows+" desconhecidas • "+page.unprojectedRows+" sem projeção\nNão comprova execução nem referências globais.");
        root.addView(status);
        Spinner mode=new Spinner(activity);mode.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Endereço de origem","Índice da instrução","Endereço de destino","Segmento:offset","Indiretos","Overflow"}));root.addView(mode);
        Spinner segment=new Spinner(activity);segment.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,new String[]{"ES","CS","SS","DS","FS","GS"}));root.addView(segment);
        EditText input=new EditText(activity);input.setSingleLine(true);input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(18)});
        input.setHint("Endereço hexadecimal ou índice decimal");root.addView(input);
        mode.setSelection(page.mode-1);segment.setSelection(page.segment==0?0:page.segment-1);
        input.setText(page.mode>=5?"":page.mode==2?Long.toString(page.key):Long.toUnsignedString(page.key,16));
        AdapterView.OnItemSelectedListener listener=new AdapterView.OnItemSelectedListener(){
            public void onNothingSelected(AdapterView<?> p){}
            public void onItemSelected(AdapterView<?> p,View v,int position,long id){
                segment.setEnabled(position==3);input.setEnabled(position<4);
            }
        };
        mode.setOnItemSelectedListener(listener);segment.setEnabled(page.mode==4);input.setEnabled(page.mode<5);
        Button search=new Button(activity);search.setText("Consultar referências");root.addView(search);
        TextView range=new TextView(activity);range.setText(page.references.isEmpty()?"Nenhuma referência encontrada.":"Resultados "+(page.start+1)+"–"+(page.start+page.references.size())+" de "+page.total);root.addView(range);
        ListView list=new ListView(activity);list.setAdapter(new BaseAdapter(){
            public int getCount(){return page.references.size();}
            public Object getItem(int i){return page.references.get(i);}
            public long getItemId(int i){return page.references.get(i).id;}
            public View getView(int i,View recycled,ViewGroup parent){
                TextView t=recycled instanceof TextView?(TextView)recycled:new TextView(activity);
                NativeReferenceBridge.Reference r=page.references.get(i);
                t.setPadding(10,8,10,8);t.setText(OperandPresentation.hex(r.address)+" → "+target(r)+"\n"+kind(r.kind)+" • "+location(r.location));return t;
            }
        });root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,160)));
        TextView detail=new TextView(activity);detail.setTextIsSelectable(true);root.addView(detail);
        LinearLayout pages=new LinearLayout(activity);
        Button previous=new Button(activity),next=new Button(activity);
        previous.setText("Página anterior");next.setText("Próxima página");previous.setEnabled(page.start>0);next.setEnabled(page.next.isPresent());
        pages.addView(previous,new LinearLayout.LayoutParams(0,-2,1));pages.addView(next,new LinearLayout.LayoutParams(0,-2,1));root.addView(pages);
        Button origin=new Button(activity),destination=new Button(activity);origin.setText("Abrir origem");destination.setText("Abrir destino");
        origin.setEnabled(false);destination.setEnabled(false);root.addView(origin);root.addView(destination);
        ScrollView scroll=new ScrollView(activity);scroll.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Referências cruzadas (experimental)").setView(scroll).setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        int[] selected={-1};
        BooleanSupplier active=()->current.getAsBoolean()&&dialog.isShowing();
        java.util.function.IntConsumer choose=i->{
            if(!active.getAsBoolean()||i<0||i>=page.references.size())return;
            selected[0]=i;NativeReferenceBridge.Reference r=page.references.get(i);
            InteractiveDisassemblyModel.Line line=view.lines.get(r.row);
            detail.setText("#"+r.id+" • instrução "+r.row+" • "+kind(r.kind)+"\n"+line.family+" • "+line.bytesText+"\n"+target(r)+" • "+location(r.location)+"\nPredicado: "+r.predicate+" / "+r.value);
            origin.setEnabled(true);destination.setEnabled(r.targetKind==1&&r.location==1&&r.kind<=2&&view.find(r.target).isPresent());
        };
        list.setOnItemClickListener((parent,v,i,id)->choose.accept(i));
        search.setOnClickListener(v->{
            if(!active.getAsBoolean())return;
            int m=mode.getSelectedItemPosition()+1;
            try{query.search(dialog,m,m==4?segment.getSelectedItemPosition()+1:0,key(m,input.getText().toString()),0);}
            catch(IllegalArgumentException e){input.setError("Consulta inválida");}
        });
        previous.setOnClickListener(v->{if(active.getAsBoolean())query.search(dialog,page.mode,page.segment,page.key,Math.max(0,page.start-PAGE_SIZE));});
        next.setOnClickListener(v->{if(active.getAsBoolean()&&page.next.isPresent())query.search(dialog,page.mode,page.segment,page.key,page.next.getAsInt());});
        origin.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0)navigate.open(dialog,page.references.get(selected[0]).row);});
        destination.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0){
            NativeReferenceBridge.Reference r=page.references.get(selected[0]);
            if(r.targetKind==1&&r.location==1&&r.kind<=2)view.find(r.target).ifPresent(row->navigate.open(dialog,row));
        }});
        dialog.show();dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(active.getAsBoolean())navigate.open(dialog,originalRow);});
        if(!page.references.isEmpty())choose.accept(0);
        return dialog;
    }
}
