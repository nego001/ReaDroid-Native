package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.widget.*;
import android.text.InputFilter;
import java.util.function.BooleanSupplier;

/** Region selection only; all bytes remain in the private immutable native session. */
final class ElfExplorerDialog {
    interface OpenWindow { void open(NativeElfExplorerBridge.Session session,int section,long relative,int length,int state); }
    private ElfExplorerDialog(){}
    static AlertDialog show(Activity activity,NativeElfExplorerBridge.Session session,BooleanSupplier current,OpenWindow callback){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        NativeElfExplorerBridge.Catalog catalog=session.catalog;
        if(catalog.regions.isEmpty())return new AlertDialog.Builder(activity).setTitle("Nenhuma região ELF elegível")
            .setMessage("Seções rejeitadas: "+catalog.rejected.size()+". Nenhum fallback para cabeçalhos ou dados.").setPositiveButton("Fechar",null).show();
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView info=new TextView(activity);
        info.setText("ELF • somente leitura\nRegiões aceitas: "+catalog.regions.size()+" • rejeitadas: "+catalog.rejected.size()+"\nEscolha uma região e um limite de instrução conhecido.");
        root.addView(info);
        TextView architecture=new TextView(activity);
        architecture.setText("Arquitetura ELF: "+new String[]{"","x86","x86-64","ARM32","Thumb","ARM64","ARM32 / Thumb (estado explícito)"}[catalog.architecture]);
        root.addView(architecture);
        Spinner regions=new Spinner(activity);
        String[] labels=new String[catalog.regions.size()];
        for(int i=0;i<labels.length;i++){NativeElfExplorerBridge.Region r=catalog.regions.get(i);
            labels[i]="Seção #"+r.section+" • VA "+OperandPresentation.hex(r.address)+" • "+r.size+" B";}
        regions.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,labels));root.addView(regions);
        Spinner state=new Spinner(activity);
        state.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,new String[]{"Selecione ARM ou Thumb","ARM32","Thumb"}));
        if(catalog.architecture==6)root.addView(state);
        EditText relative=new EditText(activity);relative.setSingleLine(true);relative.setHint("Offset relativo à seção (decimal)");
        relative.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);relative.setFilters(new InputFilter[]{new InputFilter.LengthFilter(10)});relative.setText("0");root.addView(relative);
        EditText length=new EditText(activity);length.setSingleLine(true);length.setHint("Bytes (1–4096)");
        length.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);length.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4)});root.addView(length);
        TextView coords=new TextView(activity);root.addView(coords);
        Runnable updateDefaults=()->{
            int position=regions.getSelectedItemPosition();
            if(position<0||position>=catalog.regions.size())return;
            NativeElfExplorerBridge.Region r=catalog.regions.get(position);
            int selectedState=catalog.architecture==6?state.getSelectedItemPosition():0;
            int arch=catalog.architecture==6?(selectedState==1?3:selectedState==2?4:0):catalog.architecture;
            int align=arch==3||arch==5?4:arch==4?2:1;
            long max=Math.min(r.size,4096);
            long aligned=max-max%align;
            coords.setText("Offset no arquivo: "+OperandPresentation.hex(r.fileOffset)+"\nVA: "+OperandPresentation.hex(r.address)+"\nTamanho: "+r.size+" bytes");
            length.setText(aligned>0?Long.toString(aligned):"");
        };
        regions.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onNothingSelected(android.widget.AdapterView<?> p){}
            public void onItemSelected(android.widget.AdapterView<?> p,android.view.View v,int position,long id){
                relative.setText("0");updateDefaults.run();
            }
        });
        if(catalog.architecture==6)state.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onNothingSelected(android.widget.AdapterView<?> p){}
            public void onItemSelected(android.widget.AdapterView<?> p,android.view.View v,int position,long id){info.setError(null);updateDefaults.run();}
        });
        AlertDialog d=new AlertDialog.Builder(activity).setTitle("Regiões executáveis ELF").setView(root)
            .setNegativeButton("Fechar",null).setPositiveButton("Decodificar",null).create();
        d.show();
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(!current.getAsBoolean()){d.dismiss();return;}
            int position=regions.getSelectedItemPosition();
            if(position<0||position>=catalog.regions.size())return;
            NativeElfExplorerBridge.Region r=catalog.regions.get(position);
            int selectedState=catalog.architecture==6?state.getSelectedItemPosition():0;
            if(catalog.architecture==6&&selectedState==0){info.setError("Selecione ARM ou Thumb");return;}
            try{
                long off=Long.parseLong(relative.getText().toString());int n=Integer.parseInt(length.getText().toString());
                int arch=catalog.architecture==6?(selectedState==1?3:4):catalog.architecture;
                int align=arch==3||arch==5?4:arch==4?2:1;
                if(off<0||n<1||n>4096||off>r.size-n||(r.address+off)%align!=0||n%align!=0)throw new NumberFormatException();
                d.dismiss();callback.open(session,r.section,off,n,selectedState);
            }catch(NumberFormatException e){length.setError("Janela fora da região ou desalinhada");}
        });
        return d;
    }
}
