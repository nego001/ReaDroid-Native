package com.readroid.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Spinner;
import android.widget.TextView;
import android.text.InputFilter;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

/** Bounded debug-only entry-relative byte preview. No instruction execution. */
final class DisassemblyExplorerDialog {
    private DisassemblyExplorerDialog(){}
    static AlertDialog show(Activity activity,InteractiveDisassemblyModel.View page,long entrySize,int shown,BooleanSupplier current){
        String description="Entrada: "+entrySize+" bytes • "+page.stop+"\n"
            +(entrySize>shown?"Prefixo parcial; CRC completo não verificado.":"Entrada completa; CRC verificado.")
            +"\nOffsets da entrada; famílias, não assembly completo.";
        return showPage(activity,page,shown,description,current);
    }
    static AlertDialog showElf(Activity activity,NativeElfExplorerBridge.Window window,BooleanSupplier current){
        String description="ELF • seção #"+window.region.section+" • "+window.view.stop
            +"\nOffset no arquivo: "+OperandPresentation.hex(window.fileOffset)
            +" • VA: "+OperandPresentation.hex(window.view.start)
            +"\nOffset de pesquisa relativo à janela; CRC da entrada verificado."
            +"\nFamílias, não assembly completo. Restante da seção: "+window.remaining+" B.";
        return showPage(activity,window.view,window.view.consumed+window.view.remaining,description,current);
    }
    static AlertDialog showPe(Activity activity,NativePeExplorerBridge.Window window,BooleanSupplier current){
        String description="PE • seção #"+window.region.section+" "+PeExplorerDialog.sectionName(window.region.name())+" • "+window.view.stop
            +"\nOffset no arquivo: "+OperandPresentation.hex(window.fileOffset)
            +" • RVA: "+OperandPresentation.hex(window.rva)
            +"\nVA preferencial: "+OperandPresentation.hex(window.view.start)
            +"\nOffset de pesquisa relativo à janela; CRC da entrada verificado."
            +"\nFamílias, não assembly completo. Restante da seção: "+window.remaining+" B.";
        return showPage(activity,window.view,window.view.consumed+window.view.remaining,description,current);
    }
    interface OpenGraph {void open(AlertDialog owner,int selectedRow);}
    interface PageNavigation {void move(AlertDialog owner,boolean forward);}
    interface SectionSearch {void search(AlertDialog owner,InstructionSearchModel.Mode mode,String query);}
    static AlertDialog showExecutable(Activity activity,ExecutablePagination pagination,BooleanSupplier current,PageNavigation navigation,SectionSearch sectionSearch,int selectedRow,OpenGraph graph,OpenGraph references,OpenGraph functions,OpenGraph dataFlow){
        return showExecutable(activity,pagination,current,navigation,sectionSearch,selectedRow,graph,references,functions,dataFlow,null);
    }
    static AlertDialog showExecutable(Activity activity,ExecutablePagination pagination,BooleanSupplier current,PageNavigation navigation,SectionSearch sectionSearch,int selectedRow,OpenGraph graph,OpenGraph references,OpenGraph functions,OpenGraph dataFlow,OpenGraph ir){
        NativeExecutableBridge.Window window=pagination.current();
        boolean pe=window.region.format==NativeExecutableBridge.PE;
        String description=(pe?"PE":"ELF")+" • seção #"+window.region.section
            +(pe?" "+ExecutableExplorerDialog.sectionName(window.region.name()):"")+" • "+window.view.stop
            +"\nOffset no arquivo: "+OperandPresentation.hex(window.fileOffset)
            +(pe?" • RVA: "+OperandPresentation.hex(window.relativeVirtualAddress().getAsLong())+"\nVA preferencial: ":"\nVA: ")
            +OperandPresentation.hex(window.view.start)
            +"\nOffset de pesquisa relativo à janela; CRC da entrada verificado."
            +"\nFamílias, não assembly completo. Restante da seção: "+window.remaining+" B.";
        description+="\nJanela: offset relativo "+window.relative+" • histórico "+pagination.historySize()+"/"+ExecutablePagination.MAX_HISTORY;
        if(!pagination.canNext()&&window.remaining>0)description+="\nContinuação automática indisponível: limite incompleto ou desalinhado.";
        return showPage(activity,window.view,window.view.consumed+window.view.remaining,description,current,navigation,pagination.canPrevious(),pagination.canNext(),sectionSearch,selectedRow,graph,references,functions,dataFlow,ir);
    }
    private static AlertDialog showPage(Activity activity,InteractiveDisassemblyModel.View page,int shown,String description,BooleanSupplier current){
        return showPage(activity,page,shown,description,current,null,false,false,null,0,null,null,null,null,null);
    }
    private static AlertDialog showPage(Activity activity,InteractiveDisassemblyModel.View page,int shown,String description,BooleanSupplier current,PageNavigation navigation,boolean canPrevious,boolean canNext,SectionSearch sectionSearch,int selectedRow,OpenGraph graph,OpenGraph references,OpenGraph functions,OpenGraph dataFlow,OpenGraph ir){
        if(!current.getAsBoolean()||!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return null;
        LinearLayout root=new LinearLayout(activity);root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(16,8,16,8);
        TextView status=new TextView(activity);
        status.setText("Somente leitura • "+page.consumed+"/"+shown+" bytes decodificados\n"
            +description);
        root.addView(status);
        Spinner mode=new Spinner(activity);
        String[] modes={"Endereço (hex)","Offset","Família","Operando","Hexadecimal","Cobertura"};
        mode.setAdapter(new ArrayAdapter<>(activity,android.R.layout.simple_spinner_dropdown_item,modes));
        root.addView(mode);
        EditText query=new EditText(activity);query.setSingleLine(true);query.setHint("Pesquisar na página");
        query.setFilters(new InputFilter[]{new InputFilter.LengthFilter(256)});root.addView(query);
        LinearLayout actions=new LinearLayout(activity);
        Button search=new Button(activity);search.setText("Buscar");actions.addView(search,new LinearLayout.LayoutParams(0,-2,1));
        Button reset=new Button(activity);reset.setText("Limpar");actions.addView(reset,new LinearLayout.LayoutParams(0,-2,1));
        root.addView(actions);
        Button searchSection=new Button(activity);
        if(sectionSearch!=null){searchSection.setText("Buscar entre janelas");root.addView(searchSection);}
        TextView count=new TextView(activity);root.addView(count);
        ListView list=new ListView(activity);
        root.addView(list,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,180)));
        TextView detail=new TextView(activity);detail.setTextIsSelectable(true);detail.setTextSize(12);
        android.widget.ScrollView scroll=new android.widget.ScrollView(activity);scroll.addView(detail);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,NegrescoTheme.dp(activity,90)));
        LinearLayout nav=new LinearLayout(activity);
        Button prev=new Button(activity);prev.setText("Anterior");nav.addView(prev,new LinearLayout.LayoutParams(0,-2,1));
        Button next=new Button(activity);next.setText("Próxima");nav.addView(next,new LinearLayout.LayoutParams(0,-2,1));
        root.addView(nav);
        Button previousPage=new Button(activity),nextPage=new Button(activity);
        if(navigation!=null){
            LinearLayout pages=new LinearLayout(activity);
            previousPage.setText("Janela anterior");nextPage.setText("Próxima janela");
            previousPage.setEnabled(canPrevious);nextPage.setEnabled(canNext);
            pages.addView(previousPage,new LinearLayout.LayoutParams(0,-2,1));pages.addView(nextPage,new LinearLayout.LayoutParams(0,-2,1));root.addView(pages);
        }
        Button graphButton=new Button(activity);
        if(graph!=null){graphButton.setText("Grafo de fluxo");root.addView(graphButton);}
        Button referenceButton=new Button(activity);
        if(references!=null){referenceButton.setText("Referências cruzadas");root.addView(referenceButton);}
        Button functionButton=new Button(activity);
        if(functions!=null){functionButton.setText("Explorar funções");root.addView(functionButton);functionButton.setEnabled(!page.lines.isEmpty());}
        Button flowButton=new Button(activity);
        if(dataFlow!=null){flowButton.setText("Explorar fluxo de dados");root.addView(flowButton);flowButton.setEnabled(!page.lines.isEmpty());}
        Button irButton=new Button(activity);
        if(ir!=null){irButton.setText("Explorar IR e SSA");root.addView(irButton);irButton.setEnabled(!page.lines.isEmpty());}
        android.widget.ScrollView container=new android.widget.ScrollView(activity);container.addView(root);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Explorador de instruções (experimental)").setView(container).setPositiveButton("Fechar",null).create();
        // Virtualized ListView rows avoid eagerly constructing thousands of text labels.
        final class Controller {
            List<Integer> indices=new ArrayList<>();int selected=-1;
            boolean valid(){if(current.getAsBoolean())return true;dialog.dismiss();return false;}
            void select(int p){
                if(!valid())return;
                selected=p>=0&&p<indices.size()?p:-1;
                prev.setEnabled(selected>0);next.setEnabled(selected>=0&&selected+1<indices.size());
                if(selected<0){detail.setText("Nenhuma instrução selecionada.");return;}
                InteractiveDisassemblyModel.Line row=page.lines.get(indices.get(selected));
                detail.setText(row.addressText+" • "+row.family+" • "+row.coverage+"\n"+row.bytesText+"\n"+String.join("\n",row.operands));
                list.setSelection(selected);
            }
            void display(List<Integer> result){
                if(!valid())return;
                indices=new ArrayList<>(result);
                list.setAdapter(new android.widget.BaseAdapter(){
                    public int getCount(){return indices.size();}
                    public Object getItem(int position){return page.lines.get(indices.get(position));}
                    public long getItemId(int position){return indices.get(position);}
                    public android.view.View getView(int position,android.view.View recycled,android.view.ViewGroup parent){
                        TextView text=recycled instanceof TextView?(TextView)recycled:new TextView(activity);
                        InteractiveDisassemblyModel.Line row=(InteractiveDisassemblyModel.Line)getItem(position);
                        text.setPadding(12,8,12,8);text.setTextSize(13);
                        text.setText(row.addressText+"  "+row.family+"\n"+row.bytesText);
                        return text;
                    }
                });
                count.setText(indices.size()+" de "+page.lines.size()+" instruções");
                select(indices.isEmpty()?-1:0);
            }
            void all(){List<Integer> all=new ArrayList<>();for(int i=0;i<page.lines.size();i++)all.add(i);display(all);}
        }
        Controller c=new Controller();
        if(ir!=null)irButton.setOnClickListener(v->{if(c.valid()&&dialog.isShowing()&&c.selected>=0)ir.open(dialog,c.indices.get(c.selected));});
        if(dataFlow!=null)flowButton.setOnClickListener(v->{if(c.valid()&&dialog.isShowing()&&c.selected>=0)dataFlow.open(dialog,c.indices.get(c.selected));});
        if(functions!=null)functionButton.setOnClickListener(v->{if(c.valid()&&dialog.isShowing()&&c.selected>=0)functions.open(dialog,c.indices.get(c.selected));});
        if(references!=null)referenceButton.setOnClickListener(v->{if(c.valid()&&dialog.isShowing())references.open(dialog,c.selected>=0?c.indices.get(c.selected):0);});
        if(graph!=null)graphButton.setOnClickListener(v->{if(c.valid()&&dialog.isShowing())graph.open(dialog,c.selected>=0?c.indices.get(c.selected):0);});
        if(navigation!=null){
            previousPage.setOnClickListener(v->{if(c.valid()&&dialog.isShowing())navigation.move(dialog,false);});
            nextPage.setOnClickListener(v->{if(c.valid()&&dialog.isShowing())navigation.move(dialog,true);});
        }
        list.setOnItemClickListener((parent,view,pos,id)->c.select(pos));
        prev.setOnClickListener(v->c.select(c.selected-1));next.setOnClickListener(v->c.select(c.selected+1));
        search.setOnClickListener(v->{if(!c.valid())return;
            try{c.display(InstructionSearchModel.search(page,InstructionSearchModel.Mode.values()[mode.getSelectedItemPosition()],query.getText().toString()).indices);}
            catch(IllegalArgumentException invalid){query.setError("Consulta inválida");}});
        reset.setOnClickListener(v->{query.setText("");c.all();});
        if(sectionSearch!=null)searchSection.setOnClickListener(v->{
            if(!c.valid()||!dialog.isShowing())return;
            String q=query.getText().toString();
            try{InstructionSearchModel.Mode m=InstructionSearchModel.Mode.values()[mode.getSelectedItemPosition()];
                // Offset syntax is the same; only its coordinate origin changes.
                InstructionSearchModel.search(page,m,q);
                sectionSearch.search(dialog,m,q);
            }catch(IllegalArgumentException invalid){query.setError("Consulta inválida");}
        });
        dialog.show();c.all();if(selectedRow>0)c.select(selectedRow);return dialog;
    }
}
