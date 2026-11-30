package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputFilter;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Read-only, window-scoped GPR analysis; no instruction-removal claims. */
final class DataFlowExplorerDialog {
    static final int PAGE_SIZE=64;
    static final String[] MODES={"Instruções","Acessos aos registradores","Dependências locais","Definições propagadas","Definições na entrada do bloco","Vivacidade antes","Vivacidade depois","Vivacidade na entrada do bloco","Vivacidade na saída do bloco","Blocos básicos"};
    private static final String[] X86={"A","C","D","B","SP","BP","SI","DI"};
    interface Query {void open(AlertDialog owner,int mode,int id,int start);}
    interface Navigate {void open(AlertDialog owner,int row);}
    private DataFlowExplorerDialog(){}
    static boolean global(int mode){return mode==1||mode==10;}
    static boolean blockMode(int mode){return mode==5||mode==8||mode==9;}
    static int owner(NativeDataFlowBridge.Page p,int mode,String text){
        if(mode<1||mode>10)throw new IllegalArgumentException("mode");
        if(global(mode))return 0;
        String s=text.trim();if(!s.matches("[0-9]{1,4}"))throw new IllegalArgumentException("owner");
        int n=Integer.parseInt(s);
        if(n>=(blockMode(mode)?p.blocks:p.rows))throw new IllegalArgumentException("owner");
        return n;
    }
    static String storage(int arch,int s){
        if(arch<=2){
            if(s<4)return (arch==1?"E":"R")+X86[s]+"X";
            if(s<8)return (arch==1?"E":"R")+X86[s];
            return "R"+s;
        }
        if(arch==3||arch==4)return "R"+(s-32);
        return s==95?"SP":"X"+(s-64);
    }
    static String mask(long n){return OperandPresentation.hex(n);}
    static String origin(int kind,int id){
        switch(kind){case 1:return "Entrada do bloco #"+id;case 2:return "Instrução #"+id;case 3:return "Efeito opaco da instrução #"+id;case 4:return "Retorno desconhecido da chamada #"+id;default:throw new IllegalArgumentException("origin");}
    }
    static int instruction(NativeDataFlowBridge.Page p,NativeDataFlowBridge.Record r){
        if(p.mode==1)return r.owner;
        if(p.mode==10)return r.kind;
        if(p.mode>=3&&p.mode<=5)return r.detail>=2?r.extra:-1;
        return blockMode(p.mode)?-1:r.owner;
    }
    static String label(NativeDataFlowBridge.Page p,NativeDataFlowBridge.Record r,InteractiveDisassemblyModel.View view){
        if(p.mode==1){
            String c=r.detail==0?"GPR coberto":r.detail==1?"Desconhecido":"Não projetado";
            return "#"+r.owner+" • "+view.lines.get(r.owner).addressText+" • "+view.lines.get(r.owner).family+"\nBloco #"+r.kind+" • "+c+" • "+r.value(3)+" acessos";
        }
        if(p.mode==10)return "Bloco #"+r.owner+" • "+OperandPresentation.hex(r.value(0))+"\n"+r.detail+" instruções • "+r.value(2)+" B";
        String reg=storage(p.architecture,r.kind);
        if(p.mode==2)return reg+"\nLeitura "+mask(r.value(0))+" • Escrita "+mask(r.value(1))+"\nZerados "+mask(r.value(2))+" • Escrita definida "+mask(r.value(3));
        if(p.mode<=5)return reg+" • "+origin(r.detail,r.extra)+"\nMáscara "+mask(r.value(0))+" • Zerados "+mask(r.value(1));
        return reg+" • Máscara viva "+mask(r.value(0));
    }
    private static final String NOTICE_TAG="nddf-query-notice";
    static void showBudgetNotice(AlertDialog owner){
        if(owner==null||!owner.isShowing()||owner.getWindow()==null)return;
        View notice=owner.getWindow().getDecorView().findViewWithTag(NOTICE_TAG);
        if(notice instanceof TextView){
            ((TextView)notice).setText("Esta consulta excedeu o orçamento computacional. As demais consultas continuam disponíveis.");
            notice.setVisibility(View.VISIBLE);
        }
    }
    static AlertDialog show(Activity activity,InteractiveDisassemblyModel.View view,NativeDataFlowBridge.Page page,int originalRow,BooleanSupplier current,Query query,Navigate navigate){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!current.getAsBoolean())return null;
        if(page.pc!=view.start||page.architecture!=view.architecture||page.consumed!=view.consumed||page.requested!=view.consumed+view.remaining||page.stop!=view.stop.ordinal()||page.rows!=view.lines.size())throw new IllegalArgumentException("NDDF window mismatch");
        for(NativeDataFlowBridge.Record r:page.records){
            int row=instruction(page,r);
            if(row>=view.lines.size())throw new IllegalArgumentException("NDDF row mismatch");
            if((page.mode==1||page.mode==10)&&(row<0||view.lines.get(row).address!=r.value(0)))throw new IllegalArgumentException("NDDF address mismatch");
        }
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText("Somente leitura • análise GPR estática\n"+page.rows+" instruções • "+page.blocks+" blocos • "+page.consumed+"/"+page.requested+" B • "+view.stop
            +"\n"+MODES[page.mode-1]+(global(page.mode)?"":" • "+(blockMode(page.mode)?"bloco":"instrução")+" #"+page.owner)
            +((page.mode==4||page.mode==5)?((page.flags&1)!=0?"\nAlcançável no grafo candidato":"\nSem caminho candidato a partir das entradas"):"")
            +((page.flags&2)!=0?" • entrada candidata":"")+((page.flags&4)!=0?"\nEfeito opaco conservador":"")+((page.flags&8)!=0?"\nSaída externa ou desconhecida":"")
            +"\nNão comprova execução nem permite remover instruções.");
        root.addView(status);
        Spinner modes=new Spinner(activity);modes.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,MODES));modes.setSelection(page.mode-1);root.addView(modes);
        EditText id=new EditText(activity);id.setSingleLine(true);id.setHint("ID da instrução ou bloco");id.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4)});
        id.setText(Integer.toString(global(page.mode)?Math.max(0,originalRow):page.owner));id.setEnabled(!global(page.mode));root.addView(id);
        modes.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onNothingSelected(AdapterView<?> p){}public void onItemSelected(AdapterView<?> p,View v,int i,long x){id.setEnabled(!global(i+1));}});
        Button search=new Button(activity);search.setText("Consultar fluxo");root.addView(search);
        TextView notice=new TextView(activity);notice.setTag(NOTICE_TAG);notice.setVisibility(View.GONE);notice.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);root.addView(notice);
        TextView range=new TextView(activity);range.setText(page.records.isEmpty()?"Nenhum registro nesta consulta.":"Registros "+(page.start+1)+"–"+(page.start+page.records.size())+" de "+page.total);root.addView(range);
        ListView list=new ListView(activity);
        list.setAdapter(new BaseAdapter(){
            public int getCount(){return page.records.size();}
            public Object getItem(int i){return page.records.get(i);}
            public long getItemId(int i){return page.start+i;}
            public View getView(int i,View recycled,ViewGroup parent){TextView t=recycled instanceof TextView?(TextView)recycled:new TextView(activity);t.setPadding(10,8,10,8);t.setText(label(page,page.records.get(i),view));return t;}
        });root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,180)));
        TextView detail=new TextView(activity);detail.setTextIsSelectable(true);root.addView(detail);
        LinearLayout pages=new LinearLayout(activity);Button prev=new Button(activity),next=new Button(activity);prev.setText("Página anterior");next.setText("Próxima página");prev.setEnabled(page.start>0);next.setEnabled(page.next.isPresent());pages.addView(prev,new LinearLayout.LayoutParams(0,-2,1));pages.addView(next,new LinearLayout.LayoutParams(0,-2,1));root.addView(pages);
        Button open=new Button(activity);open.setText("Abrir instrução");open.setEnabled(false);root.addView(open);
        Button access=new Button(activity);access.setText("Ver acessos da instrução");access.setEnabled(false);root.addView(access);
        Button defs=new Button(activity);defs.setText("Ver definições propagadas");defs.setEnabled(false);root.addView(defs);
        Button live=new Button(activity);live.setText("Ver vivacidade antes");live.setEnabled(false);root.addView(live);
        Button block=new Button(activity);block.setText("Ver vivacidade na entrada do bloco");block.setEnabled(false);root.addView(block);
        ScrollView scroll=new ScrollView(activity);scroll.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Explorador de fluxo de dados (experimental)").setView(scroll).setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        BooleanSupplier active=()->current.getAsBoolean()&&dialog.isShowing();
        int[] selected={-1};
        java.util.function.IntConsumer select=i->{
            if(!active.getAsBoolean()||i<0||i>=page.records.size())return;
            selected[0]=i;NativeDataFlowBridge.Record r=page.records.get(i);int row=instruction(page,r);
            boolean valid=row>=0&&row<view.lines.size();
            detail.setText(label(page,r,view)+(valid?"\n"+view.lines.get(row).addressText+" • "+view.lines.get(row).family+" • "+view.lines.get(row).bytesText:""));
            open.setEnabled(valid);access.setEnabled(valid);defs.setEnabled(valid);live.setEnabled(valid);
            block.setEnabled(page.mode==10||page.mode>=3&&page.mode<=5&&r.detail==1);
        };
        list.setOnItemClickListener((p,v,i,k)->select.accept(i));
        search.setOnClickListener(v->{if(!active.getAsBoolean())return;notice.setVisibility(View.GONE);int m=modes.getSelectedItemPosition()+1;try{query.open(dialog,m,owner(page,m,id.getText().toString()),0);}catch(IllegalArgumentException e){id.setError("ID inválido");}});
        prev.setOnClickListener(v->{if(active.getAsBoolean()){notice.setVisibility(View.GONE);query.open(dialog,page.mode,page.owner,Math.max(0,page.start-PAGE_SIZE));}});
        next.setOnClickListener(v->{if(active.getAsBoolean()&&page.next.isPresent()){notice.setVisibility(View.GONE);query.open(dialog,page.mode,page.owner,page.next.getAsInt());}});
        open.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&open.isEnabled())navigate.open(dialog,instruction(page,page.records.get(selected[0])));});
        access.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&access.isEnabled())query.open(dialog,2,instruction(page,page.records.get(selected[0])),0);});
        defs.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&defs.isEnabled())query.open(dialog,4,instruction(page,page.records.get(selected[0])),0);});
        live.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&live.isEnabled())query.open(dialog,6,instruction(page,page.records.get(selected[0])),0);});
        block.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&block.isEnabled()){
            NativeDataFlowBridge.Record r=page.records.get(selected[0]);
            query.open(dialog,8,page.mode==10?r.owner:r.extra,0);
        }});
        dialog.show();dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(active.getAsBoolean())navigate.open(dialog,originalRow);});
        if(!page.records.isEmpty())select.accept(0);return dialog;
    }
}
