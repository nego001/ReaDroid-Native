package com.readroid.app;
import android.app.Activity;
import android.app.AlertDialog;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Declared symbols only; no demangling or inferred instruction boundaries. */
final class SymbolExplorerDialog {
    static final int PAGE_SIZE=64;
    interface OpenPage {void open(AlertDialog owner,int table,long start);}
    interface OpenCandidate {void open(AlertDialog owner,int table,long start,int selected);}
    private SymbolExplorerDialog(){}
    static String name(NativeSymbolBridge.Entry entry){
        if(entry.nameKind==0)return "(ausente)";
        if(entry.nameKind==2)return "(nome acima do limite)";
        StringBuilder s=new StringBuilder();
        for(byte v:entry.name()){
            int n=v&255;
            if(n>=32&&n<=126&&n!=92)s.append((char)n);
            else s.append(String.format(java.util.Locale.ROOT,"\\x%02X",n));
        }
        return s.length()==0?"(sem nome)":s.toString();
    }
    private static String status(int n){
        return new String[]{"Candidato declarado","Não é função","Indefinido/especial","Região não executável",
            "Fora da região","Extensão fora da região","Estado ARM não resolvido","Desalinhado"}[n];
    }
    static AlertDialog catalog(Activity activity,NativeSymbolBridge.Session session,BooleanSupplier current,OpenPage open){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        if(session.tables.isEmpty())return new AlertDialog.Builder(activity).setTitle("Símbolos declarados")
            .setMessage("Nenhuma tabela de símbolos ELF disponível.").setPositiveButton("Fechar",null).show();
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView info=new TextView(activity);info.setText("Somente leitura • "+(session.executable.format==1?"ELF":"COFF clássico")
            +"\nSímbolos não comprovam limites de instrução. Arquivos sem símbolos podem apresentar páginas vazias.");root.addView(info);
        Spinner tables=new Spinner(activity);String[] labels=new String[session.tables.size()];
        for(int i=0;i<labels.length;i++){
            NativeSymbolBridge.Table t=session.tables.get(i);
            labels[i]=session.executable.format==2?"COFF clássico":"Tabela #"+t.section+(t.dynamic?" • dinâmica":" • estática");
        }
        tables.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,labels));root.addView(tables);
        AlertDialog d=new AlertDialog.Builder(activity).setTitle("Tabelas de símbolos").setView(root)
            .setNegativeButton("Fechar",null).setPositiveButton("Abrir tabela",null).create();
        d.show();
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            int i=tables.getSelectedItemPosition();
            if(current.getAsBoolean()&&d.isShowing()&&i>=0&&i<session.tables.size())open.open(d,session.tables.get(i).section,0);
        });
        return d;
    }
    static AlertDialog page(Activity activity,NativeSymbolBridge.Session session,int table,NativeSymbolBridge.Page page,
                            BooleanSupplier current,OpenPage open,OpenCandidate candidate){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        boolean coff=session.executable.format==2;
        boolean limited=coff&&page.next.isPresent()&&page.next.getAsLong()>NativeSymbolBridge.MAX_COFF_CURSOR;
        TextView info=new TextView(activity);info.setText("Tabela "+table+" • início "+page.start+" • "+page.entries.size()+" símbolos\n"
            +"Total "+page.total+(coff?" registros brutos":" símbolos")+(limited?"\nLimite de cursor COFF atingido":"")
            +"\nSelecione um candidato; abertura não comprova início de função. Paginação posterior segue a região.");root.addView(info);
        ListView list=new ListView(activity);int[] selected={-1};
        list.setAdapter(new BaseAdapter(){
            public int getCount(){return page.entries.size();}
            public Object getItem(int i){return page.entries.get(i);}
            public long getItemId(int i){return i;}
            public android.view.View getView(int i,android.view.View recycled,android.view.ViewGroup parent){
                TextView row=recycled instanceof TextView?(TextView)recycled:new TextView(activity);
                NativeSymbolBridge.Entry e=page.entries.get(i);
                row.setPadding(12,8,12,8);
                row.setText(name(e)+" • #"+e.index+"\n"+status(e.status)+(e.candidate()?" • VA "+OperandPresentation.hex(e.address):""));
                return row;
            }
        });root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,200)));
        TextView detail=new TextView(activity);detail.setText("Nenhum símbolo selecionado.");root.addView(detail);
        Button next=new Button(activity);next.setText("Próxima página de símbolos");next.setEnabled(page.next.isPresent()&&!limited);root.addView(next);
        AlertDialog d=new AlertDialog.Builder(activity).setTitle("Explorador de símbolos").setView(root)
            .setNegativeButton("Fechar",null).setPositiveButton("Decodificar candidato",null).create();d.show();
        Button decode=d.getButton(AlertDialog.BUTTON_POSITIVE);decode.setEnabled(false);
        list.setOnItemClickListener((parent,v,pos,id)->{
            if(!current.getAsBoolean()||pos<0||pos>=page.entries.size())return;
            NativeSymbolBridge.Entry e=page.entries.get(pos);selected[0]=pos;decode.setEnabled(e.candidate());
            detail.setText(name(e)+" • "+status(e.status)+(e.candidate()?"\nSeção #"+e.section+" • offset "+e.relative+
                "\nTamanho declarado: "+(e.declaredSize.isPresent()?Long.toString(e.declaredSize.getAsLong()):"desconhecido"):""));
        });
        decode.setOnClickListener(v->{
            if(current.getAsBoolean()&&d.isShowing()&&selected[0]>=0&&page.entries.get(selected[0]).candidate())
                candidate.open(d,table,page.start,selected[0]);
        });
        next.setOnClickListener(v->{if(current.getAsBoolean()&&d.isShowing()&&page.next.isPresent()&&!limited)open.open(d,table,page.next.getAsLong());});
        return d;
    }
}
