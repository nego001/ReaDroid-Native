package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputFilter;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Local candidate analysis. Explicit seed is the selected instruction, not a symbol. */
final class FunctionExplorerDialog {
    static final int PAGE_SIZE=64;
    interface Query {void open(AlertDialog owner,int mode,int id,int start);}
    interface Navigate {void open(AlertDialog owner,int row);}
    private static final String[] MODES={"Funções candidatas","Blocos da função","Pontos de chamada","Origens da chamada","Evidências da função","Fronteiras da função","Entradas rejeitadas","Chamadas de saída","Membros do componente","Funções do bloco"};
    private static final String[] REJECT={"","Fora da janela","Cauda não decodificada","Interior de instrução","Instrução desconhecida","Indireto","Overflow"};
    private static final String[] FRONTIER={"","Outra entrada","Bloco desconhecido","Interior de instrução","Não decodificado","Fora da janela","Indireto","Overflow","Retorno","Trap","Desconhecido","Fim da janela"};
    private FunctionExplorerDialog(){}
    static int ownerLimit(NativeFunctionBridge.Page p,int mode){
        switch(mode){case 2:case 5:case 6:case 8:return p.functions;case 4:return p.sites;case 9:return p.components;case 10:return p.blocks;default:return 0;}
    }
    static boolean global(int m){return m==1||m==3||m==7;}
    static int owner(NativeFunctionBridge.Page p,int m,String text){
        if(m<1||m>10)throw new IllegalArgumentException("mode");
        if(global(m))return 0;
        String s=text.trim();if(!s.matches("[0-9]{1,4}"))throw new IllegalArgumentException("id");
        int n=Integer.parseInt(s);if(n>=ownerLimit(p,m))throw new IllegalArgumentException("id");return n;
    }
    static String label(int mode,NativeFunctionBridge.Record r){
        switch(mode){
            case 1:return "Função #"+r.field(0)+" • "+OperandPresentation.hex(r.address)+"\n"+r.field(4)+" blocos • "+r.field(5)+" instruções • "+r.field(6)+" B • componente #"+r.field(7)+((r.payload&2)!=0?" • ciclo candidato":"")+((r.payload&1)!=0?" • retorno hipotético":"");
            case 2:return "Bloco #"+r.field(0)+" • "+OperandPresentation.hex(r.address)+"\n"+r.field(2)+" instruções • "+r.field(4)+" B • "+r.field(5)+" origens candidatas";
            case 3:return "Chamada #"+r.field(0)+" • "+OperandPresentation.hex(r.address)+"\n"+(r.field(4)==0?"Função #"+r.payload:REJECT[r.field(4)]+(r.field(7)==1?" "+OperandPresentation.hex(r.payload):""))+" • "+r.field(3)+" origens";
            case 4:case 9:case 10:return "Função #"+r.field(0);
            case 5:return r.field(0)==1?"Entrada explícita #"+r.field(1):"Chamada na instrução #"+r.field(1);
            case 6:return "Bloco #"+r.field(0)+" • "+FRONTIER[r.field(4)]+(r.field(4)<=2?" #"+r.address:r.field(4)<=5?" "+OperandPresentation.hex(r.address):"");
            case 7:return "Rejeição #"+r.field(0)+" • "+REJECT[r.field(5)]+(r.field(6)==1?" "+OperandPresentation.hex(r.address):"");
            case 8:return "Função #"+r.field(0)+" → Função #"+r.field(1)+" • chamada #"+r.field(2);
            default:throw new IllegalArgumentException("mode");
        }
    }
    static int instruction(int mode,NativeFunctionBridge.Record r){
        switch(mode){case 1:return r.field(2);case 2:case 3:return r.field(1);case 5:return r.field(0)==2?r.field(1):-1;case 7:return r.field(1)==2?r.field(2):-1;default:return -1;}
    }
    static AlertDialog show(Activity activity,InteractiveDisassemblyModel.View view,NativeFunctionBridge.Page page,int originalRow,BooleanSupplier current,Query query,Navigate navigate){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!current.getAsBoolean())return null;
        if(page.pc!=view.start||page.architecture!=view.architecture||page.consumed!=view.consumed||page.requested!=view.consumed+view.remaining||page.stop!=view.stop.ordinal())throw new IllegalArgumentException("function window mismatch");
        for(NativeFunctionBridge.Record record:page.records){
            int row=instruction(page.mode,record);
            if(row>=0&&row>=view.lines.size())throw new IllegalArgumentException("function row mismatch");
            if((page.mode==1||page.mode==2||page.mode==3)&&(row<0||view.lines.get(row).address!=record.address))
                throw new IllegalArgumentException("function address mismatch");
        }
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText("Somente leitura • análise local de candidatos\n"+page.functions+" funções candidatas • "+page.blocks+" blocos • "+page.sites+" chamadas\n"+page.components+" componentes • "+page.rejected+" rejeições • "+page.seedCount+" entradas explícitas\n"+page.consumed+"/"+page.requested+" bytes • "+view.stop+"\nNão comprova limites definitivos nem execução.");
        root.addView(status);
        Spinner modes=new Spinner(activity);modes.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,MODES));modes.setSelection(page.mode-1);root.addView(modes);
        EditText id=new EditText(activity);id.setSingleLine(true);id.setHint("ID da função, chamada, bloco ou componente");id.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4)});id.setText(Integer.toString(page.owner));root.addView(id);
        id.setEnabled(!global(page.mode));
        modes.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onNothingSelected(AdapterView<?> p){}public void onItemSelected(AdapterView<?> p,View v,int i,long x){id.setEnabled(!global(i+1));}});
        Button search=new Button(activity);search.setText("Consultar funções");root.addView(search);
        TextView range=new TextView(activity);range.setText(page.records.isEmpty()?"Nenhum registro.":"Registros "+(page.start+1)+"–"+(page.start+page.records.size())+" de "+page.total);root.addView(range);
        ListView list=new ListView(activity);list.setAdapter(new BaseAdapter(){
            public int getCount(){return page.records.size();}
            public Object getItem(int i){return page.records.get(i);}
            public long getItemId(int i){return page.start+i;}
            public View getView(int i,View recycled,ViewGroup parent){TextView t=recycled instanceof TextView?(TextView)recycled:new TextView(activity);t.setPadding(10,8,10,8);t.setText(label(page.mode,page.records.get(i)));return t;}
        });root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,160)));
        TextView detail=new TextView(activity);detail.setTextIsSelectable(true);root.addView(detail);
        LinearLayout pages=new LinearLayout(activity);Button prev=new Button(activity),next=new Button(activity);prev.setText("Página anterior");next.setText("Próxima página");prev.setEnabled(page.start>0);next.setEnabled(page.next.isPresent());pages.addView(prev,new LinearLayout.LayoutParams(0,-2,1));pages.addView(next,new LinearLayout.LayoutParams(0,-2,1));root.addView(pages);
        Button open=new Button(activity);open.setText("Abrir instrução");open.setEnabled(false);root.addView(open);
        Button members=new Button(activity);members.setText("Ver blocos da função");members.setEnabled(false);root.addView(members);
        Button calls=new Button(activity);calls.setText("Ver chamadas de saída");calls.setEnabled(false);root.addView(calls);
        Button evidence=new Button(activity);evidence.setText("Ver evidências");evidence.setEnabled(false);root.addView(evidence);
        ScrollView scroll=new ScrollView(activity);scroll.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Explorador de funções (experimental)").setView(scroll).setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        BooleanSupplier active=()->current.getAsBoolean()&&dialog.isShowing();
        int[] selected={-1};
        java.util.function.IntConsumer select=i->{
            if(!active.getAsBoolean()||i<0||i>=page.records.size())return;selected[0]=i;
            NativeFunctionBridge.Record r=page.records.get(i);int row=instruction(page.mode,r);
            boolean valid=row>=0&&row<view.lines.size();
            detail.setText(label(page.mode,r)+(valid?"\n"+view.lines.get(row).family+" • "+view.lines.get(row).bytesText:""));
            open.setEnabled(valid);boolean function=page.mode==1||page.mode==4||page.mode==9||page.mode==10;
            members.setEnabled(function);calls.setEnabled(function);evidence.setEnabled(function);
        };
        list.setOnItemClickListener((p,v,i,k)->select.accept(i));
        search.setOnClickListener(v->{if(!active.getAsBoolean())return;int m=modes.getSelectedItemPosition()+1;try{query.open(dialog,m,owner(page,m,id.getText().toString()),0);}catch(IllegalArgumentException e){id.setError("ID inválido");}});
        prev.setOnClickListener(v->{if(active.getAsBoolean())query.open(dialog,page.mode,page.owner,Math.max(0,page.start-PAGE_SIZE));});
        next.setOnClickListener(v->{if(active.getAsBoolean()&&page.next.isPresent())query.open(dialog,page.mode,page.owner,page.next.getAsInt());});
        open.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0){int row=instruction(page.mode,page.records.get(selected[0]));if(row>=0&&row<view.lines.size())navigate.open(dialog,row);}});
        members.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&(page.mode==1||page.mode==4||page.mode==9||page.mode==10))query.open(dialog,2,page.records.get(selected[0]).field(0),0);});
        calls.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&calls.isEnabled())query.open(dialog,8,page.records.get(selected[0]).field(0),0);});
        evidence.setOnClickListener(v->{if(active.getAsBoolean()&&selected[0]>=0&&evidence.isEnabled())query.open(dialog,5,page.records.get(selected[0]).field(0),0);});
        dialog.show();dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(active.getAsBoolean())navigate.open(dialog,originalRow);});
        if(!page.records.isEmpty())select.accept(0);return dialog;
    }
}
