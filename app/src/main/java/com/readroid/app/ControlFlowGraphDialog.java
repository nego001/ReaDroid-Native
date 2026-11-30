package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Local, bounded graph preview. Each node is a candidate basic block.
 *  Large graphs use a complete virtualized list rather than a giant canvas.
 */
final class ControlFlowGraphDialog {
    static final int MAX_DRAWN_BLOCKS=48;
    interface Back {void back(AlertDialog owner);}
    private ControlFlowGraphDialog(){}
    static String kind(int k){return new String[]{"Sequencial","Salto","Chamada","Possível retorno","Condição não tomada","Retorno","Trap","Desconhecido"}[k];}
    static String destination(NativeControlFlowBridge.Edge e){
        switch(e.destination){
            case 0:return "Bloco #"+e.payload;
            case 1:return "Interior de instrução "+OperandPresentation.hex(e.payload);
            case 2:return "Não decodificado "+OperandPresentation.hex(e.payload);
            case 3:return "Fora da janela "+OperandPresentation.hex(e.payload);
            case 4:return "Indireto não resolvido";
            case 5:return "Overflow";
            case 6:return "Retorno";
            case 7:return "Trap";
            case 8:return "Desconhecido";
            default:return "Fim da janela";
        }
    }
    static final class Diagram extends View {
        private final NativeControlFlowBridge.Graph graph;
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float dp;
        private final int foreground,background;
        Diagram(Context c,NativeControlFlowBridge.Graph g){
            super(c);graph=g;dp=c.getResources().getDisplayMetrics().density;
            android.util.TypedValue value=new android.util.TypedValue();
            boolean found=c.getTheme().resolveAttribute(android.R.attr.textColorPrimary,value,true);
            foreground=found?value.resourceId!=0?c.getResources().getColorStateList(value.resourceId,c.getTheme()).getDefaultColor():value.data:Color.GRAY;
            background=Color.argb(20,Color.red(foreground),Color.green(foreground),Color.blue(foreground));
            setContentDescription("Diagrama de fluxo: "+g.blocks.size()+" blocos, "+g.edges.size()+" conexões. Lista textual disponível abaixo.");
        }
        @Override protected void onMeasure(int w,int h){
            setMeasuredDimension(MeasureSpec.getSize(w),(int)((16+graph.blocks.size()*76)*dp));
        }
        @Override protected void onDraw(Canvas canvas){
            super.onDraw(canvas);
            float x=20*dp,right=Math.max(x+100*dp,getWidth()-60*dp);
            float mid=(x+right)/2;
            paint.setStrokeWidth(1.5f*dp);
            for(NativeControlFlowBridge.Edge e:graph.edges){
                if(e.destination!=0)continue;
                int to=(int)e.payload;
                float y1=(12+e.from*76+48)*dp,y2=(12+to*76)*dp;
                paint.setColor(e.kind==4?0xffd97706:0xff4389df);
                paint.setStyle(Paint.Style.STROKE);
                Path p=new Path();
                if(to==e.from+1){p.moveTo(mid,y1);p.lineTo(mid,y2);}
                else{
                    float lane=right+(12+(e.from%3)*8)*dp;
                    p.moveTo(right,y1-12*dp);p.lineTo(lane,y1-12*dp);
                    p.lineTo(lane,y2+16*dp);p.lineTo(right,y2+16*dp);
                }
                canvas.drawPath(p,paint);
                if(to==e.from+1){canvas.drawLine(mid-4*dp,y2-5*dp,mid,y2,paint);canvas.drawLine(mid+4*dp,y2-5*dp,mid,y2,paint);}
                else{canvas.drawLine(right+5*dp,y2+12*dp,right,y2+16*dp,paint);canvas.drawLine(right+5*dp,y2+20*dp,right,y2+16*dp,paint);}
            }
            for(int i=0;i<graph.blocks.size();i++){
                NativeControlFlowBridge.Block b=graph.blocks.get(i);float y=(12+i*76)*dp;
                paint.setStyle(Paint.Style.FILL);paint.setColor(background);
                canvas.drawRoundRect(x,y,right,y+48*dp,6*dp,6*dp,paint);
                paint.setStyle(Paint.Style.STROKE);paint.setColor(foreground);
                canvas.drawRoundRect(x,y,right,y+48*dp,6*dp,6*dp,paint);
                paint.setStyle(Paint.Style.FILL);paint.setTextSize(12*dp);
                canvas.drawText("#"+i+"  "+OperandPresentation.hex(b.address),x+7*dp,y+17*dp,paint);
                paint.setTextSize(11*dp);
                canvas.drawText(b.rowCount+" instruções • "+b.length+" B",x+7*dp,y+34*dp,paint);
            }
        }
    }
    static AlertDialog show(Activity activity,NativeControlFlowBridge.Graph graph,BooleanSupplier current,Back back){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText(graph.blocks.size()+" blocos • "+graph.edges.size()+" conexões\n"+
            graph.consumed+"/"+graph.requested+" bytes decodificados • "+DisassemblyViewerModel.Stop.values()[graph.stop]+
            "\nFluxo candidato da janela; não comprova execução. Retornos de chamadas são possíveis, não garantidos.");
        root.addView(status);
        if(!graph.blocks.isEmpty()&&graph.blocks.size()<=MAX_DRAWN_BLOCKS){
            ScrollView diagram=new ScrollView(activity);diagram.addView(new Diagram(activity,graph));
            root.addView(diagram,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,200)));
        }else if(graph.blocks.size()>MAX_DRAWN_BLOCKS){
            TextView note=new TextView(activity);note.setText("Grafo extenso: lista completa de blocos e conexões.");root.addView(note);
        }
        ListView list=new ListView(activity);
        list.setAdapter(new BaseAdapter(){
            public int getCount(){return graph.blocks.size();}
            public Object getItem(int i){return graph.blocks.get(i);}
            public long getItemId(int i){return i;}
            public View getView(int i,View recycled,android.view.ViewGroup parent){
                TextView row=recycled instanceof TextView?(TextView)recycled:new TextView(activity);
                NativeControlFlowBridge.Block b=graph.blocks.get(i);
                StringBuilder label=new StringBuilder("Bloco #"+i+" • "+OperandPresentation.hex(b.address)+" • "+b.rowCount+" instruções");
                for(NativeControlFlowBridge.Edge e:graph.outgoing(i))
                    label.append("\n").append(kind(e.kind)).append(" → ").append(destination(e));
                row.setPadding(10,8,10,8);row.setText(label.toString());return row;
            }
        });
        root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,180)));
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Grafo de fluxo (experimental)").setView(root)
            .setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(current.getAsBoolean()&&dialog.isShowing())back.back(dialog);else dialog.dismiss();});
        return dialog;
    }
}
