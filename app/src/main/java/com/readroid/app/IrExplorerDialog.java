package com.readroid.app;
import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputFilter;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Read-only NDIR explorer for the exact executable window. */
final class IrExplorerDialog {
    static final int PAGE_SIZE=64;
    static final String[] MODES={"Instruções IR","Definições SSA","Entradas Phi","Dependências SSA","Expressões originais","Expressões simplificadas","Transformações","Constantes e bits conhecidos"};
    private static final String[] OPS={"","INPUT","CONST","BOOL","UNKNOWN","BINARY","EXTRACT","EXTEND","SELECT","UNARY","SHIFT","CONCAT"};
    private static final String[] BIN={"","ADD","SUB","MUL","AND","OR","XOR","EQ","ULT"};
    private static final String[] SHIFT={"","SHL","LSHR","ASHR","ROL","ROR"};
    private static final String[] RULE={"Sem alteração","Constante","Identidade","Anulador","Autocancelamento","Duplo unário","Seleção","Extração","Rotação","Soma combinada"};
    interface Query {void open(AlertDialog owner,int mode,int id,int start);}
    interface Back {void open(AlertDialog owner,int row);}
    private IrExplorerDialog(){}
    static boolean global(int m){return m==1||m==2||m==8;}
    static int owner(NativeIrBridge.Page page,int mode,String value){
        if(mode<1||mode>8)throw new IllegalArgumentException("mode");
        if(global(mode))return 0;
        String text=value.trim();if(!text.matches("[0-9]{1,6}"))throw new IllegalArgumentException("owner");
        int id=Integer.parseInt(text);
        if(id>=(mode==3?page.definitions:page.rows))throw new IllegalArgumentException("owner");
        return id;
    }
    private static String hex(long n){return OperandPresentation.hex(n);}
    private static String ref(int n){return n==NativeIrBridge.NONE?"—":"#"+n;}
    private static String literal(NativeIrBridge.Record r){
        byte[] b=r.payload();StringBuilder s=new StringBuilder("0x");
        for(int i=r.field(6)-1;i>=0;i--){s.append("0123456789ABCDEF".charAt((b[i]&255)>>>4));s.append("0123456789ABCDEF".charAt(b[i]&15));}return s.toString();
    }
    static String label(NativeIrBridge.Page p,NativeIrBridge.Record r,InteractiveDisassemblyModel.View view){
        int id=r.field(0),k=r.field(1),d=r.field(2),x=r.field(3),y=r.field(4),z=r.field(5),arg=r.field(6);
        switch(p.mode){
            case 1:return "#"+id+" • "+view.lines.get(id).addressText+" • "+view.lines.get(id).family+"\nBloco #"+k+" • "+(d==1?"GPR":d==2?"Sem efeito GPR":"Opaco")+(arg!=0?" • barreira":"")+" • SSA "+ref(x)+" • "+y+" nós";
            case 2:{
                String reg=DataFlowExplorerDialog.storage(p.architecture,k);
                if(d==1)return "#"+id+" • "+reg+" • Phi do bloco #"+x+"\n"+arg+" entradas";
                if(d==2)return "#"+id+" • "+reg+" • escrita na instrução #"+x+"\nIR %"+y+" • anterior "+ref(z)+" • máscara "+hex(r.word(0))+" • zerados "+hex(r.word(1));
                return "#"+id+" • "+reg+" • opaco na instrução #"+x;
            }
            case 3:return "#"+id+" • "+(k==0?"Entrada externa desconhecida":"Bloco #"+d+" → SSA #"+x);
            case 4:return "Entrada "+id+" • "+DataFlowExplorerDialog.storage(p.architecture,k)+" • SSA #"+d+"\nMáscara "+hex(r.word(0));
            case 5:case 6:{
                String op=OPS[k];String tail="";
                switch(k){
                    case 1:tail=" slot "+arg;break;
                    case 2:tail=" "+literal(r);break;
                    case 3:tail=arg==0?" false":" true";break;
                    case 5:op=BIN[arg];tail=" %"+x+", %"+y;break;
                    case 6:tail=" %"+x+" ["+arg+" + "+d+"]";break;
                    case 7:op=arg==1?"ZEXT":"SEXT";tail=" %"+x;break;
                    case 8:tail=" %"+x+", %"+y+", %"+z;break;
                    case 9:op=arg==1?"NOT":"NEG";tail=" %"+x;break;
                    case 10:op=SHIFT[arg];tail=" %"+x+", "+r.word(1);break;
                    case 11:tail=" %"+x+", %"+y;break;
                    default:break;
                }
                return "%"+id+" = "+op+tail+" : "+(d==0?"bool":"i"+d)+(r.field(7)==1?"\nOrigem "+hex(r.word(0)):"");
            }
            case 7:return "%"+id+" → %"+k+" • "+RULE[d];
            case 8:{
                long known=r.word(0),value=r.word(1);int width=p.architecture==2||p.architecture==5?64:32;
                return "SSA #"+id+" • "+DataFlowExplorerDialog.storage(p.architecture,k)+"\n"+Long.bitCount(known)+"/"+width+" bits conhecidos • "+(known==0?"desconhecido":"valor conhecido "+hex(value))+"\nMáscara "+hex(known);
            }
            default:throw new IllegalArgumentException("mode");
        }
    }
    private static final String NOTICE="ndir-notice";
    static void showNotice(AlertDialog dialog,String message){
        if(dialog==null||!dialog.isShowing()||dialog.getWindow()==null)return;
        View v=dialog.getWindow().getDecorView().findViewWithTag(NOTICE);
        if(v instanceof TextView){((TextView)v).setText(message);v.setVisibility(View.VISIBLE);}
    }
    static AlertDialog show(Activity a,InteractiveDisassemblyModel.View view,NativeIrBridge.Page p,int row,BooleanSupplier current,Query query,Back back){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!current.getAsBoolean())return null;
        if(p.architecture!=view.architecture||p.pc!=view.start||p.consumed!=view.consumed||p.requested!=view.consumed+view.remaining||p.rows!=view.lines.size()||p.stop!=view.stop.ordinal())throw new IllegalArgumentException("NDIR window mismatch");
        LinearLayout root=new LinearLayout(a);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(a);status.setText("Somente leitura • IR estático GPR\n"+p.rows+" instruções • "+p.blocks+" blocos • "+p.definitions+" definições\n"+p.consumed+"/"+p.requested+" B • "+view.stop+(p.flags!=0?"\nEntradas externas possíveis":"")+"\nNão é execução nem pseudocódigo completo.");root.addView(status);
        Spinner modes=new Spinner(a);modes.setAdapter(new ArrayAdapter<>(a,android.R.layout.simple_spinner_dropdown_item,MODES));modes.setSelection(p.mode-1);root.addView(modes);
        EditText id=new EditText(a);id.setSingleLine(true);id.setHint("ID da instrução ou definição");id.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);id.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});
        id.setText(Integer.toString(global(p.mode)?row:p.owner));id.setEnabled(!global(p.mode));root.addView(id);
        modes.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onNothingSelected(AdapterView<?> v){}public void onItemSelected(AdapterView<?> v,View item,int i,long x){id.setEnabled(!global(i+1));}});
        Button search=new Button(a);search.setText("Consultar IR");root.addView(search);
        TextView notice=new TextView(a);notice.setTag(NOTICE);notice.setVisibility(View.GONE);notice.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);root.addView(notice);
        TextView range=new TextView(a);range.setText(p.records.isEmpty()?"Nenhum registro nesta consulta.":"Registros "+(p.start+1)+"–"+(p.start+p.records.size())+" de "+p.total);root.addView(range);
        ListView list=new ListView(a);list.setAdapter(new BaseAdapter(){
            public int getCount(){return p.records.size();}
            public Object getItem(int i){return p.records.get(i);}
            public long getItemId(int i){return p.start+i;}
            public View getView(int i,View recycled,ViewGroup parent){TextView t=recycled instanceof TextView?(TextView)recycled:new TextView(a);t.setPadding(10,8,10,8);t.setText(label(p,p.records.get(i),view));return t;}
        });root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(a,180)));
        TextView detail=new TextView(a);detail.setTextIsSelectable(true);root.addView(detail);
        LinearLayout links=new LinearLayout(a);links.setOrientation(LinearLayout.VERTICAL);root.addView(links);
        LinearLayout nav=new LinearLayout(a);Button prev=new Button(a),next=new Button(a);prev.setText("Página anterior");next.setText("Próxima página");prev.setEnabled(p.start>0);next.setEnabled(p.next.isPresent());nav.addView(prev,new LinearLayout.LayoutParams(0,-2,1));nav.addView(next,new LinearLayout.LayoutParams(0,-2,1));root.addView(nav);
        ScrollView scroll=new ScrollView(a);scroll.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(a).setTitle("Explorador IR (experimental)").setView(scroll).setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        BooleanSupplier active=()->current.getAsBoolean()&&dialog.isShowing();
        java.util.function.IntConsumer select=i->{
            if(!active.getAsBoolean()||i<0||i>=p.records.size())return;
            detail.setText(label(p,p.records.get(i),view));
            links.removeAllViews();
            for(IrNavigation.Link link:IrNavigation.links(p,i)){
                Button b=new Button(a);b.setText(link.label);links.addView(b);
                b.setOnClickListener(v->{if(active.getAsBoolean()){
                    notice.setVisibility(View.GONE);query.open(dialog,link.mode,link.owner,link.start);
                }});
            }
            int target=p.mode==1?p.records.get(i).field(0):p.mode==2&&p.records.get(i).field(2)!=1?p.records.get(i).field(3):p.mode>=4&&p.mode<=7?p.owner:-1;
            if(target>=0&&target<view.lines.size()){
                Button open=new Button(a);open.setText("Abrir instrução no disassembly");links.addView(open);
                open.setOnClickListener(v->{if(active.getAsBoolean())back.open(dialog,target);});
            }
        };
        list.setOnItemClickListener((parent,v,i,k)->select.accept(i));
        search.setOnClickListener(v->{if(!active.getAsBoolean())return;notice.setVisibility(View.GONE);int m=modes.getSelectedItemPosition()+1;try{query.open(dialog,m,owner(p,m,id.getText().toString()),0);}catch(IllegalArgumentException e){id.setError("ID inválido");}});
        prev.setOnClickListener(v->{if(active.getAsBoolean())query.open(dialog,p.mode,p.owner,Math.max(0,p.start-PAGE_SIZE));});
        next.setOnClickListener(v->{if(active.getAsBoolean()&&p.next.isPresent())query.open(dialog,p.mode,p.owner,p.next.getAsInt());});
        dialog.show();dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(active.getAsBoolean())back.open(dialog,row);});
        if(!p.records.isEmpty())select.accept(0);return dialog;
    }
}
