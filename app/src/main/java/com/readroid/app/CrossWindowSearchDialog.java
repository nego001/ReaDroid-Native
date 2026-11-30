package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Immutable bounded results from the current verified boundary, not a whole-file scan. */
final class CrossWindowSearchDialog {
    interface OpenMatch {void open(AlertDialog owner,CrossWindowInstructionSearch.Match match);}
    interface ReturnToPage {void back(AlertDialog owner);}
    private CrossWindowSearchDialog(){}
    private static String reason(CrossWindowInstructionSearch.Stop stop){
        switch(stop){
            case SECTION_END:return "Fim da seção";
            case PARTIAL:return "Decodificação parcial: busca interrompida";
            case UNALIGNED_TAIL:return "Final desalinhado: busca interrompida";
            case WINDOW_LIMIT:return "Limite de janelas atingido";
            case BYTE_LIMIT:return "Limite de bytes atingido";
            case MATCH_LIMIT:return "Limite de resultados atingido";
            default:throw new IllegalArgumentException("unknown search stop");
        }
    }
    static AlertDialog show(Activity activity,CrossWindowInstructionSearch.Result result,BooleanSupplier current,OpenMatch open,ReturnToPage back){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText(result.matches.size()+" resultados • "+result.windows+" janelas\n"
            +result.decodedBytes+"/"+result.requestedBytes+" bytes decodificados\n"+reason(result.stop)
            +"\nBusca a partir da janela atual, dentro da seção. Offset relativo à seção.");
        root.addView(status);
        ListView list=new ListView(activity);
        list.setAdapter(new BaseAdapter(){
            public int getCount(){return result.matches.size();}
            public Object getItem(int i){return result.matches.get(i);}
            public long getItemId(int i){return i;}
            public android.view.View getView(int i,android.view.View recycled,android.view.ViewGroup parent){
                TextView row=recycled instanceof TextView?(TextView)recycled:new TextView(activity);
                CrossWindowInstructionSearch.Match m=result.matches.get(i);
                row.setPadding(12,8,12,8);
                row.setText(OperandPresentation.hex(m.address)+" • "+m.family+"\n"+m.bytes+" • seção +"+m.sectionOffset);
                return row;
            }
        });
        root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,240)));
        AlertDialog d=new AlertDialog.Builder(activity).setTitle("Resultados entre janelas").setView(root)
            .setNegativeButton("Voltar à janela",null).setPositiveButton("Fechar",null).create();
        d.show();
        d.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(current.getAsBoolean()&&d.isShowing())back.back(d);else d.dismiss();});
        list.setOnItemClickListener((parent,view,pos,id)->{
            if(current.getAsBoolean()&&d.isShowing()&&pos>=0&&pos<result.matches.size())open.open(d,result.matches.get(pos));
            else d.dismiss();
        });
        return d;
    }
}
