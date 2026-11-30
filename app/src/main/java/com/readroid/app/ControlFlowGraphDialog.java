package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import android.widget.*;
import java.util.function.BooleanSupplier;

/** Local, bounded graph preview. Each node is a candidate basic block.
 *  Fixed viewport; full virtualized list remains authoritative.
 */
final class ControlFlowGraphDialog {
    interface Back {void back(AlertDialog owner,int row);}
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
        private final Path edgePath=new Path();
        private final GraphViewport viewport;
        private final int[] visibleEdges=new int[GraphViewport.EDGE_DRAW_BUDGET];
        private final String[] titles,subtitles;
        private int lastDrawnNodes,lastDrawnEdges,lastHiddenEdges;
        private final float dp;
        private final int foreground,background;
        private float zoom=1f,panX=0,panY=0,lastX,lastY,downX,downY;
        private int selected=-1;
        private boolean moved;
        private java.util.function.IntConsumer selection;
        private final android.view.ScaleGestureDetector scaler;
        Diagram(Context c,NativeControlFlowBridge.Graph g){
            super(c);graph=g;dp=c.getResources().getDisplayMetrics().density;
            viewport=new GraphViewport(g);titles=new String[g.blocks.size()];subtitles=new String[g.blocks.size()];
            android.util.TypedValue value=new android.util.TypedValue();
            boolean found=c.getTheme().resolveAttribute(android.R.attr.textColorPrimary,value,true);
            foreground=found?value.resourceId!=0?c.getResources().getColorStateList(value.resourceId,c.getTheme()).getDefaultColor():value.data:Color.GRAY;
            background=Color.argb(20,Color.red(foreground),Color.green(foreground),Color.blue(foreground));
            scaler=new android.view.ScaleGestureDetector(c,new android.view.ScaleGestureDetector.SimpleOnScaleGestureListener(){
                @Override public boolean onScale(android.view.ScaleGestureDetector d){zoomBy(d.getScaleFactor(),d.getFocusX(),d.getFocusY());moved=true;return true;}
            });
            setClickable(true);
            setContentDescription("Diagrama de fluxo: "+g.blocks.size()+" blocos, "+g.edges.size()+" conexões. Lista textual disponível abaixo.");
        }
        @Override protected void onMeasure(int w,int h){
            setMeasuredDimension(MeasureSpec.getSize(w),MeasureSpec.getSize(h));
        }
        int drawnNodes(){return lastDrawnNodes;}
        int drawnEdges(){return lastDrawnEdges;}
        int hiddenEdges(){return lastHiddenEdges;}
        @Override protected void onSizeChanged(int w,int h,int oldw,int oldh){super.onSizeChanged(w,h,oldw,oldh);clamp();}
        private float right(){return Math.max(120*dp,getWidth()-60*dp);}
        private void clamp(){
            float contentWidth=Math.max(getWidth(),right()+36*dp),contentHeight=(16+graph.blocks.size()*76)*dp;
            panX=Math.max(Math.min(0,getWidth()-contentWidth*zoom),Math.min(0,panX));
            panY=Math.max(Math.min(0,getHeight()-contentHeight*zoom),Math.min(0,panY));
        }
        void zoomBy(float factor,float x,float y){
            if(!Float.isFinite(factor)||factor<=0||!Float.isFinite(x)||!Float.isFinite(y))return;
            float old=zoom;zoom=Math.max(.5f,Math.min(3f,zoom*factor));
            panX=x-(x-panX)*zoom/old;panY=y-(y-panY)*zoom/old;clamp();invalidate();
        }
        void resetViewport(){zoom=1;panX=panY=0;invalidate();}
        float zoomLevel(){return zoom;}
        int selectedBlock(){return selected;}
        void selectBlock(int i,boolean reveal){
            if(i<0||i>=graph.blocks.size())return;
            selected=i;
            if(reveal){panY=getHeight()/2f-(36+i*76)*dp*zoom;clamp();}
            invalidate();
        }
        void onSelect(java.util.function.IntConsumer callback){selection=callback;}
        int hit(float x,float y){
            if(!Float.isFinite(x)||!Float.isFinite(y)||x<0||y<0||x>=getWidth()||y>=getHeight())return -1;
            float gx=(x-panX)/zoom,gy=(y-panY)/zoom;
            if(gx<20*dp||gx>right()||gy<12*dp)return -1;
            int i=(int)((gy/dp-12)/76);
            return i>=0&&i<graph.blocks.size()&&gy<=(12+i*76+48)*dp?i:-1;
        }
        @Override public boolean performClick(){super.performClick();return true;}
        @Override public boolean onTouchEvent(android.view.MotionEvent event){
            scaler.onTouchEvent(event);
            float x=event.getX(),y=event.getY();
            switch(event.getActionMasked()){
                case android.view.MotionEvent.ACTION_DOWN:
                    if(getParent()!=null)getParent().requestDisallowInterceptTouchEvent(true);downX=lastX=x;downY=lastY=y;moved=false;return true;
                case android.view.MotionEvent.ACTION_POINTER_DOWN:moved=true;return true;
                case android.view.MotionEvent.ACTION_POINTER_UP:moved=true;lastX=x;lastY=y;return true;
                case android.view.MotionEvent.ACTION_MOVE:
                    if(!scaler.isInProgress()&&event.getPointerCount()==1){
                        if(Math.abs(x-downX)+Math.abs(y-downY)>8*dp)moved=true;
                        if(moved){panX+=x-lastX;panY+=y-lastY;clamp();invalidate();}
                    }
                    lastX=x;lastY=y;return true;
                case android.view.MotionEvent.ACTION_UP:
                    getParent().requestDisallowInterceptTouchEvent(false);
                    if(!moved){int i=hit(x,y);if(i>=0&&selection!=null)selection.accept(i);performClick();}
                    return true;
                case android.view.MotionEvent.ACTION_CANCEL:getParent().requestDisallowInterceptTouchEvent(false);moved=true;return true;
                default:return true;
            }
        }
        @Override protected void onDraw(Canvas canvas){
            super.onDraw(canvas);
            canvas.save();canvas.translate(panX,panY);canvas.scale(zoom,zoom);
            float x=20*dp,right=right();
            float mid=(x+right)/2;
            paint.setStrokeWidth(1.5f*dp);
            float top=-panY/(zoom*dp),bottom=(getHeight()-panY)/(zoom*dp);
            int first=viewport.first(top),end=viewport.end(bottom);
            lastDrawnNodes=Math.max(0,end-first);
            int crossing=viewport.edges(top,bottom,selected,visibleEdges);
            lastDrawnEdges=Math.min(crossing,visibleEdges.length);lastHiddenEdges=crossing-lastDrawnEdges;
            for(int edgeIndex=0;edgeIndex<lastDrawnEdges;edgeIndex++){
                NativeControlFlowBridge.Edge e=graph.edges.get(visibleEdges[edgeIndex]);
                int to=(int)e.payload;
                float y1=(12+e.from*76+48)*dp,y2=(12+to*76)*dp;
                paint.setColor(e.kind==4?0xffd97706:0xff4389df);
                paint.setStyle(Paint.Style.STROKE);
                Path p=edgePath;p.rewind();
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
            for(int i=first;i<end;i++){
                NativeControlFlowBridge.Block b=graph.blocks.get(i);float y=(12+i*76)*dp;
                paint.setStyle(Paint.Style.FILL);paint.setColor(background);
                canvas.drawRoundRect(x,y,right,y+48*dp,6*dp,6*dp,paint);
                paint.setStyle(Paint.Style.STROKE);paint.setColor(i==selected?0xff4389df:foreground);
                canvas.drawRoundRect(x,y,right,y+48*dp,6*dp,6*dp,paint);
                paint.setStyle(Paint.Style.FILL);paint.setColor(foreground);paint.setTextSize(12*dp);
                if(titles[i]==null){titles[i]="#"+i+"  "+OperandPresentation.hex(b.address);subtitles[i]=b.rowCount+" instruções • "+b.length+" B";}
                canvas.drawText(titles[i],x+7*dp,y+17*dp,paint);
                paint.setTextSize(11*dp);
                canvas.drawText(subtitles[i],x+7*dp,y+34*dp,paint);
            }
            canvas.restore();
            if(lastHiddenEdges>0){
                paint.setStyle(Paint.Style.FILL);paint.setColor(0xff704700);canvas.drawRect(0,getHeight()-22*dp,getWidth(),getHeight(),paint);
                paint.setColor(Color.WHITE);paint.setTextSize(11*dp);canvas.drawText("+"+lastHiddenEdges+" conexões na lista",6*dp,getHeight()-7*dp,paint);
            }
        }
    }
    static AlertDialog show(Activity activity,NativeControlFlowBridge.Graph graph,InteractiveDisassemblyModel.View page,int originalRow,BooleanSupplier current,Back back){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        if(graph==null||page==null||graph.pc!=page.start||graph.architecture!=page.architecture||graph.consumed!=page.consumed||graph.requested!=page.consumed+page.remaining||graph.stop!=page.stop.ordinal())throw new IllegalArgumentException("graph/page mismatch");
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText(graph.blocks.size()+" blocos • "+graph.edges.size()+" conexões\n"+
            graph.consumed+"/"+graph.requested+" bytes decodificados • "+DisassemblyViewerModel.Stop.values()[graph.stop]+
            "\nFluxo candidato da janela; não comprova execução. Retornos de chamadas são possíveis, não garantidos.");
        root.addView(status);
        if(graph.blocks.isEmpty()){
            TextView empty=new TextView(activity);empty.setText("Nenhum bloco decodificado; não há conexões verificáveis nesta janela.");root.addView(empty);
        }
        final Diagram diagram=!graph.blocks.isEmpty()?new Diagram(activity,graph):null;
        if(diagram!=null){
            LinearLayout controls=new LinearLayout(activity);
            for(String label:new String[]{"−","+","Redefinir"}){
                Button button=new Button(activity);button.setText(label);controls.addView(button,new LinearLayout.LayoutParams(0,-2,1));
                button.setOnClickListener(v->{if(label.equals("Redefinir"))diagram.resetViewport();else diagram.zoomBy(label.equals("+")?1.25f:.8f,diagram.getWidth()/2f,diagram.getHeight()/2f);});
            }
            root.addView(controls);root.addView(diagram,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,180)));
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
        root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,120)));
        TextView detail=new TextView(activity);detail.setTextSize(12);detail.setTextIsSelectable(true);
        ScrollView details=new ScrollView(activity);details.addView(detail);root.addView(details,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,70)));
        int[] selected={-1};
        Button inspect=new Button(activity);inspect.setText("Abrir instrução do bloco");inspect.setEnabled(false);root.addView(inspect);
        Button follow=new Button(activity);follow.setText("Seguir conexão interna");follow.setEnabled(false);
        Spinner edges=new Spinner(activity);root.addView(edges);root.addView(follow);
        java.util.function.IntConsumer choose=i->{
            if(!current.getAsBoolean()||i<0||i>=graph.blocks.size())return;
            selected[0]=i;NativeControlFlowBridge.Block block=graph.blocks.get(i);
            list.setSelection(i);if(diagram!=null)diagram.selectBlock(i,true);
            InteractiveDisassemblyModel.Line first=page.lines.get(block.firstRow);
            detail.setText("Bloco #"+i+" • "+first.addressText+"\n"+first.family+" • "+first.bytesText+"\n"+block.rowCount+" instruções • "+block.length+" bytes");
            java.util.List<String> labels=new java.util.ArrayList<>();
            for(NativeControlFlowBridge.Edge e:graph.outgoing(i))labels.add(kind(e.kind)+" → "+destination(e));
            edges.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,labels));
            inspect.setEnabled(true);
            follow.setEnabled(!graph.outgoing(i).isEmpty()&&graph.outgoing(i).get(0).destination==0);
        };
        edges.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onNothingSelected(android.widget.AdapterView<?> a){follow.setEnabled(false);}
            public void onItemSelected(android.widget.AdapterView<?> a,View v,int position,long id){
                int i=selected[0];follow.setEnabled(i>=0&&position>=0&&position<graph.outgoing(i).size()&&graph.outgoing(i).get(position).destination==0);
            }
        });
        list.setOnItemClickListener((parent,v,i,id)->choose.accept(i));
        if(diagram!=null)diagram.onSelect(choose);
        follow.setOnClickListener(v->{
            int i=selected[0],j=edges.getSelectedItemPosition();
            if(current.getAsBoolean()&&i>=0&&j>=0&&j<graph.outgoing(i).size()){
                NativeControlFlowBridge.Edge e=graph.outgoing(i).get(j);if(e.destination==0)choose.accept((int)e.payload);
            }
        });
        ScrollView container=new ScrollView(activity);container.setFillViewport(true);container.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Grafo de fluxo (experimental)").setView(container)
            .setNegativeButton("Voltar às instruções",null).setPositiveButton("Fechar",null).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{if(current.getAsBoolean()&&dialog.isShowing())back.back(dialog,originalRow);else dialog.dismiss();});
        inspect.setOnClickListener(v->{if(current.getAsBoolean()&&dialog.isShowing()&&selected[0]>=0)back.back(dialog,graph.blocks.get(selected[0]).firstRow);});
        for(int i=0;i<graph.blocks.size();i++){NativeControlFlowBridge.Block block=graph.blocks.get(i);if(originalRow>=block.firstRow&&originalRow<block.firstRow+block.rowCount){choose.accept(i);break;}}
        return dialog;
    }
}
