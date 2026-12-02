package com.readroid.app;

import android.app.Activity;
import android.graphics.Color;
import android.text.Editable;
import android.text.InputFilter;
import android.text.TextWatcher;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.HorizontalScrollView;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Locale;

/** Interactive read-only APK directory browser; paths are display-only. */
public final class ExplorerView {
    private final Activity activity;
    private final LinearLayout list;
    private final P7ExplorerChrome chrome;
    private final LinearLayout quickFilters;
    private final TextView advancedSelection;
    private static final String[] QUICK_CATEGORIES = {
        "Todos", "Smali", "Recursos", "Imagens", "XML"
    };
    private final TextView breadcrumb;
    private final TextView countLabel;
    private final TextView indexWarning;
    private boolean indexUnavailable = false;
    private final Button upButton;
    private final EditText search;
    private final Button filterButton;
    private String activeCategory = "Todos";
    private int pageLimit = 120;
    private final ArrayList<JSONObject> files = new ArrayList<>();
    private String folder = "";
    private java.io.File apkFile;
    private java.io.File indexFile;
    private int indexPageOffset = 0;
    private final EditPlan editPlan = new EditPlan();
    // Every accepted project binding invalidates edits opened against the
    // previous APK, including dialogs and in-flight background reads.
    private long projectGeneration;
    // At most one image decode across Explorer instances, including recreation.
    private static final java.util.concurrent.atomic.AtomicBoolean IMAGE_PREVIEW_BUSY =
        new java.util.concurrent.atomic.AtomicBoolean();
    private static final java.util.concurrent.atomic.AtomicBoolean HEX_PREVIEW_BUSY =
        new java.util.concurrent.atomic.AtomicBoolean();

    private static final java.util.concurrent.atomic.AtomicBoolean DISASSEMBLY_BUSY = new java.util.concurrent.atomic.AtomicBoolean();

    private Thread disassemblyWorker;
    private android.app.AlertDialog disassemblyDialog;

    private void invalidateDisassembly() {
        if(disassemblyWorker!=null) disassemblyWorker.interrupt();
        if(disassemblyDialog!=null){disassemblyDialog.dismiss();disassemblyDialog=null;}
    }

    static final class EditSession {
        final java.io.File source;
        final long generation;

        EditSession(java.io.File source, long generation) {
            this.source = source;
            this.generation = generation;
        }
    }

    EditSession captureEditSession() {
        return new EditSession(apkFile, projectGeneration);
    }

    boolean isCurrentEditSession(EditSession session) {
        return session != null && session.source != null
            && session.generation == projectGeneration
            && session.source == apkFile && session.source.isFile();
    }

    /** Called only on UI thread. Never show results from an obsolete APK. */
    boolean showForCurrentSession(EditSession session, Runnable show) {
        if (!isCurrentEditSession(session)
                || activity.isFinishing() || activity.isDestroyed()) return false;
        show.run();
        return true;
    }

    EditPlan.EditResult applyTextEditForSession(EditSession session,
            String path, String original, String replacement) {
        if (!isCurrentEditSession(session))
            throw new IllegalStateException(
                "Edição cancelada: outro APK foi aberto. Abra o arquivo no projeto atual.");
        return editPlan.applyTextEdit(path, original, replacement);
    }

    /** Restores only into the original, still-open project session. */
    void restoreEditPlanForSession(EditSession session,
            java.util.Map<String, String> changes) {
        restoreEditPlanForSession(session, changes, true);
    }

    /** F1.52: allow the caller to refresh outside the vault transaction lock. */
    void restoreEditPlanForSession(EditSession session,
            java.util.Map<String, String> changes, boolean refreshNow) {
        if (!isCurrentEditSession(session))
            throw new IllegalStateException(
                "Recuperação cancelada: outro APK foi aberto.");
        editPlan.replaceAllValidated(changes);
        if (refreshNow) render();
    }

    private static final String[] CATEGORIES = {
        "Todos", "Smali", "Recursos", "Imagens", "XML",
        "Código DEX", "Bibliotecas", "Assets", "Assinaturas/metadados",
        "Manifesto", "Outros", "Editáveis", "Alterados"
    };

    /** Session-only UI state. Never persisted to disk or reused across APKs. */
    static final class BrowseState {
        final String folder;
        final String category;
        final String query;
        final int pageLimit;
        final int indexPageOffset;

        BrowseState(String folder, String category, String query, int pageLimit) {
            this(folder, category, query, pageLimit, 0);
        }

        BrowseState(String folder, String category, String query,
                int pageLimit, int indexPageOffset) {
            this.folder = folder;
            this.category = category;
            this.query = query;
            this.pageLimit = pageLimit;
            this.indexPageOffset = indexPageOffset;
        }
    }

    BrowseState snapshotBrowseState() {
        return new BrowseState(folder, activeCategory, search.getText().toString(),
            pageLimit, indexPageOffset);
    }

    void restoreBrowseState(BrowseState state) {
        if (state == null) return;
        // Do not trust a retained folder unless it still belongs to this APK.
        // The JSON fallback may contain only a small prefix of a large APK.
        // Restore a deep folder from the real SQLite index, not exclusively
        // from the partial JSON list. Never trust the retained path alone.
        folder = isRestorableFolder(state.folder) ? state.folder : "";
        activeCategory = java.util.Arrays.asList(CATEGORIES).contains(state.category)
            ? state.category : "Todos";
        filterButton.setText("▦");
        // setText invokes the TextWatcher (which resets pagination): set the
        // retained limit afterwards and render the final, validated state.
        String safeQuery = state.query == null ? "" : state.query;
        if (safeQuery.length() > 256) safeQuery = safeQuery.substring(0, 256);
        search.setText(safeQuery);
        pageLimit = Math.max(120, Math.min(state.pageLimit,
            Math.max(120, files.size() + 120)));
        indexPageOffset = Math.max(0, Math.min(state.indexPageOffset, 150000));
        render();
    }

    private boolean hasFileBelow(String prefix) {
        for (JSONObject file : files) {
            if (file.optString("path").startsWith(prefix)) return true;
        }
        return false;
    }

    private boolean isRestorableFolder(String proposed) {
        if (proposed == null) return false;
        if (proposed.isEmpty()) return true;
        if (!proposed.endsWith("/")) return false;
        try {
            // Segment-based validation allows legitimate names such as
            // "release..backup/" but rejects traversal and absolute paths.
            ApkDiskIndex.validatePath(proposed);
            if (hasFileBelow(proposed)) return true;
            // The SQLite metadata query validates the source size and mtime
            // and checks the exact directory row (including empty folders).
            return apkFile != null && indexFile != null
                && ApkDiskIndex.containsDirectory(apkFile, indexFile, proposed);
        } catch (java.io.IOException invalidOrStale) {
            return false;
        }
    }

    /**
     * Preserve the detailed search prompt for normal fonts while keeping
     * the native EditText legible at 320dp and 200% accessibility scale.
     * This changes hint text only; search terms and indexing are untouched.
     */
    static String searchHint(int widthDp, float systemFont, float appFont) {
        float effective = Math.max(0.85f, systemFont)
            * Math.max(0.85f, appFont);
        if (effective >= 1.65f) return "Buscar no APK";
        if (widthDp <= 360) return "Buscar no APK...";
        return "Buscar arquivo pelo nome ou caminho";
    }

    public ExplorerView(Activity activity, LinearLayout parent) {
        this.activity = activity;
        // Final search is initialized before the breadcrumb callback captures it.
        search = new EditText(activity);
        chrome = new P7ExplorerChrome(activity, parent, destination -> {
            folder = destination;
            pageLimit = 120;
            indexPageOffset = 0;
            if (!search.getText().toString().isEmpty())
                search.setText("");
            render();
        });
        search.setSingleLine(true);
        // ApkDiskIndex.page() allows up to 256 characters. Without the same
        // input bound, pasting a longer query looks like a broken SQLite
        // index and permanently downgrades the session to the partial JSON.
        search.setFilters(new InputFilter[]{new InputFilter.LengthFilter(256)});
        int screenWidthDp = activity.getResources().getConfiguration().screenWidthDp;
        boolean narrow = screenWidthDp <= 360;
        search.setHint(searchHint(screenWidthDp,
            activity.getResources().getConfiguration().fontScale,
            NegrescoTheme.FONT_SCALE));
        search.setTextSize((narrow ? 13 : 14) * NegrescoTheme.FONT_SCALE);
        search.setTextColor(NegrescoTheme.TEXT);
        search.setHintTextColor(NegrescoTheme.MUTED);
        search.setBackground(NegrescoTheme.panel(activity));
        search.setPadding(NegrescoTheme.dp(activity, 12), NegrescoTheme.dp(activity, 9), NegrescoTheme.dp(activity, 12), NegrescoTheme.dp(activity, 9));
        parent.addView(search);
        // Keep all five reference chips and the extra filters on ONE row.
        LinearLayout filterRow = new LinearLayout(activity);
        filterRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams filterParams = new LinearLayout.LayoutParams(-1, -2);
        filterParams.topMargin = NegrescoTheme.dp(activity, 7);
        parent.addView(filterRow, filterParams);
        HorizontalScrollView quickScroller = new HorizontalScrollView(activity);
        quickScroller.setHorizontalScrollBarEnabled(false);
        quickScroller.setFillViewport(false);
        filterRow.addView(quickScroller, new LinearLayout.LayoutParams(0, -2, 1f));
        quickFilters = new LinearLayout(activity);
        quickFilters.setOrientation(LinearLayout.HORIZONTAL);
        quickScroller.addView(quickFilters);
        filterButton = NegrescoTheme.action(activity, "▦", false);
        filterButton.setContentDescription("Abrir filtros avançados");
        filterButton.setMinHeight(NegrescoTheme.dp(activity, 48));
        filterButton.setMinimumHeight(NegrescoTheme.dp(activity, 48));
        filterButton.setTextSize(17 * NegrescoTheme.FONT_SCALE);
        filterButton.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams advancedParams =
            new LinearLayout.LayoutParams(NegrescoTheme.dp(activity, 48),
                NegrescoTheme.dp(activity, 48));
        advancedParams.leftMargin = NegrescoTheme.dp(activity, 5);
        filterRow.addView(filterButton, advancedParams);

        // An advanced filter was previously invisible after selection because
        // none of the five quick chips remained highlighted. Show one compact,
        // accessible removable selection without hiding the reference chips.
        advancedSelection = new TextView(activity);
        advancedSelection.setTextColor(NegrescoTheme.ACCENT);
        advancedSelection.setTextSize(12 * NegrescoTheme.FONT_SCALE);
        advancedSelection.setMinHeight(NegrescoTheme.dp(activity, 48));
        advancedSelection.setGravity(android.view.Gravity.CENTER_VERTICAL);
        advancedSelection.setPadding(NegrescoTheme.dp(activity, 12), 0,
            NegrescoTheme.dp(activity, 12), 0);
        advancedSelection.setBackground(NegrescoTheme.studioCard(activity, true));
        advancedSelection.setClickable(true);
        advancedSelection.setFocusable(true);
        advancedSelection.setVisibility(View.GONE);
        LinearLayout.LayoutParams selectionParams =
            new LinearLayout.LayoutParams(-1, -2);
        selectionParams.topMargin = NegrescoTheme.dp(activity, 4);
        parent.addView(advancedSelection, selectionParams);
        advancedSelection.setOnClickListener(v -> {
            activeCategory = "Todos";
            pageLimit = 120;
            indexPageOffset = 0;
            render();
        });
        filterButton.setOnClickListener(v -> {
            new android.app.AlertDialog.Builder(activity)
                .setTitle("Filtrar arquivos")
                .setSingleChoiceItems(CATEGORIES, java.util.Arrays.asList(CATEGORIES).indexOf(activeCategory),
                    (dialog, which) -> {
                        activeCategory = CATEGORIES[which];
                        pageLimit = 120;
                        indexPageOffset = 0;
                        filterButton.setText("▦");
                        render();
                        dialog.dismiss();
                    })
                .setNegativeButton("Cancelar", null).show();
        });
        breadcrumb = new TextView(activity);
        breadcrumb.setTextColor(NegrescoTheme.ACCENT);
        breadcrumb.setPadding(0, 14, 0, 10);
        parent.addView(breadcrumb);
        countLabel = new TextView(activity);
        countLabel.setTextColor(NegrescoTheme.MUTED);
        countLabel.setTextSize(12 * NegrescoTheme.FONT_SCALE);
        parent.addView(countLabel);
        indexWarning = new TextView(activity);
        indexWarning.setText("Índice indisponível. A lista pode estar incompleta. "
            + "Reabra o APK para analisar novamente.");
        indexWarning.setTextColor(0xffffba68);
        indexWarning.setTextSize(12 * NegrescoTheme.FONT_SCALE);
        indexWarning.setPadding(NegrescoTheme.dp(activity, 9),
            NegrescoTheme.dp(activity, 8), NegrescoTheme.dp(activity, 9),
            NegrescoTheme.dp(activity, 8));
        indexWarning.setBackground(NegrescoTheme.panel(activity));
        indexWarning.setContentDescription(
            "Aviso: índice indisponível; listagem de arquivos possivelmente incompleta");
        indexWarning.setVisibility(View.GONE);
        parent.addView(indexWarning);
        upButton = NegrescoTheme.action(activity, "← Pasta anterior", false);
        parent.addView(upButton);
        upButton.setOnClickListener(v -> {
            if (!search.getText().toString().isEmpty()) {
                search.setText("");
                return;
            }
            if (folder.isEmpty()) return;
            String current = folder.substring(0, folder.length() - 1);
            int slash = current.lastIndexOf('/');
            folder = slash < 0 ? "" : current.substring(0, slash + 1);
            pageLimit = 120;
            indexPageOffset = 0;
            search.setText("");
            render();
        });
        list = new LinearLayout(activity);
        list.setOrientation(LinearLayout.VERTICAL);
        parent.addView(list);
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                pageLimit = 120; indexPageOffset = 0; render();
            }
            public void afterTextChanged(Editable e) {}
        });
        render();
    }

    /** Native Explorer back/menu controls, supplied by its actual Activity. */
    public void setNavigationActions(Runnable exit, Runnable openApk,
            Runnable reviewPlan) {
        chrome.setActions(exit, openApk, reviewPlan);
    }

    public void setFiles(JSONArray array, java.io.File apkFile) {
        // Called when a candidate APK is accepted (or when the workspace is
        // cleared). Never let an older edit dialog mutate this new binding.
        projectGeneration++;
        invalidateDisassembly();
        this.apkFile = apkFile;
        this.indexFile = null;
        indexUnavailable = false; // A new APK starts a fresh browsing session.
        indexPageOffset = 0;
        chrome.setProject(null, -1);
        files.clear();
        folder = "";
        activeCategory = "Todos";
        pageLimit = 120;
        filterButton.setText("▦");
        search.setText("");
        if (array != null) for (int i = 0; i < array.length(); i++) {
            JSONObject file = array.optJSONObject(i);
            if (file != null) files.add(file);
        }
        render();
    }

    /** Optional indexed mode. Existing JSON listing stays as a safe fallback. */
    public void setIndexedFiles(JSONArray fallback, java.io.File source,
            java.io.File index) {
        setFiles(fallback, source);
        if (source != null && source.isFile() && index != null && index.isFile())
            indexFile = index;
        else if (source != null && source.isFile())
            indexUnavailable = true; // Expected index missing.
        render();
    }

    /** Called by MainActivity only when the real report has been accepted. */
    public void setProjectSummary(String packageName, long sourceSizeBytes) {
        chrome.setProject(packageName, sourceSizeBytes);
        chrome.setEditCount(editPlan.size());
    }

    private void refreshQuickFilters() {
        quickFilters.removeAllViews();
        for (String name : QUICK_CATEGORIES) {
            final boolean selected = name.equals(activeCategory);
            TextView chip = new TextView(activity);
            chip.setText(name);
            chip.setTextSize(12 * NegrescoTheme.FONT_SCALE);
            chip.setTextColor(selected ? NegrescoTheme.ON_ACCENT : NegrescoTheme.TEXT);
            chip.setGravity(android.view.Gravity.CENTER);
            // TextView.setMinHeight() is a text-layout minimum and does
            // not set View.getMinimumHeight() on all Android versions.
            // Keep BOTH minimums so the painted 36dp pill still occupies
            // a genuine >=48dp focusable/clickable hit target.
            chip.setMinHeight(NegrescoTheme.dp(activity, 48));
            chip.setMinimumHeight(NegrescoTheme.dp(activity, 48));
            android.graphics.drawable.GradientDrawable bg =
                new android.graphics.drawable.GradientDrawable();
            bg.setColor(selected ? NegrescoTheme.ACCENT : NegrescoTheme.SURFACE);
            bg.setStroke(NegrescoTheme.dp(activity, 1),
                selected ? NegrescoTheme.ACCENT : NegrescoTheme.BORDER);
            bg.setCornerRadius(NegrescoTheme.dp(activity, 14));
            // Reference-style 36dp *painted pill* inside an accessible
            // 48dp TextView hit target. Never shrink the actual clickable
            // control: TalkBack, keyboard focus and compact screens retain
            // their existing navigation and semantics.
            int paintInset = NegrescoTheme.dp(activity, 6);
            chip.setBackground(new android.graphics.drawable.InsetDrawable(
                bg, 0, paintInset, 0, paintInset));
            // Android may replace a TextView's explicit content padding
            // when its background changes. Reapply it AFTER setBackground:
            // without this, pills shrink to the width of their text and
            // glyphs spill over the painted outline (seen on API35).
            chip.setPadding(NegrescoTheme.dp(activity, 10),
                NegrescoTheme.dp(activity, 6),
                NegrescoTheme.dp(activity, 10),
                NegrescoTheme.dp(activity, 6));
            chip.setContentDescription("Filtrar por " + name
                + (selected ? ", selecionado" : ""));
            chip.setClickable(true);
            chip.setFocusable(true);
            chip.setOnClickListener(v -> {
                if (name.equals(activeCategory)) return;
                activeCategory = name;
                pageLimit = 120;
                indexPageOffset = 0;
                filterButton.setText("▦");
                render();
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.rightMargin = NegrescoTheme.dp(activity, 5);
            quickFilters.addView(chip, lp);
        }
    }

    private void refreshAdvancedSelection() {
        boolean advanced = !java.util.Arrays.asList(QUICK_CATEGORIES)
            .contains(activeCategory);
        advancedSelection.setVisibility(advanced ? View.VISIBLE : View.GONE);
        if (advanced) {
            advancedSelection.setText("Filtro ativo: " + activeCategory
                + "  •  Toque para remover");
            advancedSelection.setContentDescription(
                "Remover filtro " + activeCategory);
        } else {
            advancedSelection.setContentDescription(null);
        }
    }

    /** Filters must reflect the real archive, including XML and images in any folder. */
    private boolean matchesCategory(String path, String type) {
        if ("Todos".equals(activeCategory)) return true;
        if ("Editáveis".equals(activeCategory)) return EditPlan.isEditable(path);
        if ("Alterados".equals(activeCategory)) return editPlan.contains(path);
        String lower = path.toLowerCase(Locale.ROOT);
        if ("Smali".equals(activeCategory)) return lower.endsWith(".smali");
        if ("XML".equals(activeCategory)) return lower.endsWith(".xml");
        if ("Imagens".equals(activeCategory))
            return lower.endsWith(".png") || lower.endsWith(".webp")
                || lower.endsWith(".jpg") || lower.endsWith(".jpeg")
                || lower.endsWith(".gif") || lower.endsWith(".bmp");
        return activeCategory.equals(type);
    }

    private void render() {
        String queryText = search.getText().toString().trim();
        chrome.updateBreadcrumb(folder, !queryText.isEmpty());
        chrome.setEditCount(editPlan.size());
        refreshQuickFilters();
        refreshAdvancedSelection();
        if (indexFile != null) {
            if (renderIndexPage()) {
                indexWarning.setVisibility(View.GONE);
                return;
            }
            indexFile = null; // Fall back on a stale or unavailable index.
            indexUnavailable = true;
        }
        indexWarning.setVisibility(indexUnavailable ? View.VISIBLE : View.GONE);
        list.removeAllViews();
        String query = search.getText().toString().trim().toLowerCase(Locale.ROOT);
        breadcrumb.setText(query.isEmpty() ? "APK / " + folder : "Busca em todo o APK: " + query);
        // The segmented trail replaces the old duplicate path label. Keep
        // the search context line visible when querying the entire APK.
        breadcrumb.setVisibility(query.isEmpty() ? View.GONE : View.VISIBLE);
        upButton.setEnabled(!folder.isEmpty() || !query.isEmpty());
        upButton.setVisibility(folder.isEmpty() && query.isEmpty()
            ? View.GONE : View.VISIBLE);
        breadcrumb.setOnClickListener(v -> {
            folder = "";
            search.setText("");
            render();
        });
        LinkedHashSet<String> folders = new LinkedHashSet<>();
        ArrayList<JSONObject> visible = new ArrayList<>();
        for (JSONObject item : files) {
            String path = item.optString("path");
            if (!matchesCategory(path, item.optString("category"))) continue;
            if (!query.isEmpty()) {
                if (path.toLowerCase(Locale.ROOT).contains(query)) visible.add(item);
            } else if (path.startsWith(folder)) {
                String rest = path.substring(folder.length());
                int slash = rest.indexOf('/');
                if (slash >= 0) folders.add(rest.substring(0, slash + 1));
                else visible.add(item);
            }
        }
        countLabel.setText((indexUnavailable ? "Prévia possivelmente incompleta  •  " : "")
            + folders.size() + " pastas  •  " + visible.size()
            + " arquivos  •  " + editPlan.size() + " alterações pendentes");
        int shown = 0;
        for (String child : folders) {
            if (shown >= pageLimit) break;
            shown++;
            final String nextFolder = folder + child;
            list.addView(new P7ExplorerEntryRow(activity, child, "Pasta",
                true, false,
                v -> enterFolder(nextFolder),
                v -> showFolderActions(child, nextFolder)));
        }
        for (JSONObject file : visible) {
            if (shown >= pageLimit) break;
            shown++;
            String path = file.optString("path");
            String name = query.isEmpty() ? path.substring(folder.length()) : path;
            boolean editable = EditPlan.isEditable(path);
            final String category = file.optString("category");
            final long sizeBytes = file.optLong("sizeBytes", -1);
            list.addView(new P7ExplorerEntryRow(activity, name,
                fileDetail(category, sizeBytes, path), false,
                editPlan.contains(path),
                v -> showFileActions(name, path, category, sizeBytes, editable),
                v -> showFileActions(name, path, category, sizeBytes, editable)));
        }
        if (shown == 0) list.addView(item(apkFile == null
            ? "Abra um APK para explorar os arquivos."
            : "Nenhum arquivo nesta pasta."));
        if (shown < folders.size() + visible.size()) {
            Button more = NegrescoTheme.action(activity,
                "Carregar mais (" + Math.min(120, folders.size() + visible.size() - shown) + ")", false);
            list.addView(more);
            more.setOnClickListener(v -> {
                pageLimit += 120;
                render();
            });
        }
    }


    /** Dispatch both edit-aware filters to the complete archive index. */
    private ApkDiskIndex.Page currentIndexPage(String query) throws java.io.IOException {
        if ("Alterados".equals(activeCategory)) {
            return ApkDiskIndex.pageChanged(apkFile, indexFile, folder, query,
                editPlan.snapshot().keySet(), indexPageOffset, 120);
        }
        return ApkDiskIndex.page(apkFile, indexFile, folder,
            query, activeCategory, indexPageOffset, 120);
    }

    /** Each visible page is bounded to 120 entries. SQLite is read-only. */
    private boolean renderIndexPage() {
        if (apkFile == null || !apkFile.isFile() || !indexFile.isFile())
            return false;
        String query = search.getText().toString().trim();
        try {
            ApkDiskIndex.Page page = currentIndexPage(query);
            if (indexPageOffset > 0 && page.items.isEmpty()) {
                indexPageOffset = 0;
                page = currentIndexPage(query);
            }
            list.removeAllViews();
            breadcrumb.setText(query.isEmpty() ? "APK / " + folder
                : "Busca em todo o APK: " + query);
            breadcrumb.setVisibility(query.isEmpty() ? View.GONE : View.VISIBLE);
            upButton.setEnabled(!folder.isEmpty() || !query.isEmpty());
            upButton.setVisibility(folder.isEmpty() && query.isEmpty()
                ? View.GONE : View.VISIBLE);
            breadcrumb.setOnClickListener(v -> {
                folder = ""; indexPageOffset = 0;
                search.setText(""); render();
            });
            countLabel.setText(page.totalMatches + " itens no índice  •  página "
                + (indexPageOffset / 120 + 1) + "  •  "
                + editPlan.size() + " alterações pendentes");
            for (ApkDiskIndex.Item file : page.items) {
                final String path = file.path;
                if (file.directory) {
                    list.addView(new P7ExplorerEntryRow(activity, file.name,
                        "Pasta", true, false,
                        v -> enterFolder(path),
                        v -> showFolderActions(file.name, path)));
                    continue;
                }
                String name = query.isEmpty() ? file.name : file.path;
                boolean editable = EditPlan.isEditable(path);
                list.addView(new P7ExplorerEntryRow(activity, name,
                    fileDetail(file.category, file.sizeBytes, path), false,
                    editPlan.contains(path),
                    v -> showFileActions(name, path, file.category,
                        file.sizeBytes, editable),
                    v -> showFileActions(name, path, file.category,
                        file.sizeBytes, editable)));
            }
            if (page.items.isEmpty()) list.addView(item("Nenhum arquivo nesta pasta."));
            if (indexPageOffset > 0) {
                Button back = NegrescoTheme.action(activity, "Página anterior", false);
                list.addView(back);
                back.setOnClickListener(v -> {
                    indexPageOffset = Math.max(0, indexPageOffset - 120);
                    render();
                });
            }
            if (page.totalMatches - indexPageOffset > page.items.size()) {
                Button next = NegrescoTheme.action(activity,
                    "Próxima página (" + Math.min(120,
                        page.totalMatches - indexPageOffset - page.items.size()) + ")", false);
                list.addView(next);
                next.setOnClickListener(v -> {
                    indexPageOffset += 120; render();
                });
            }
            return true;
        } catch (Exception staleOrInvalid) {
            // The optional index cannot destroy the open editing workspace.
            return false;
        }
    }

    /** Never invent file timestamps or child counts missing from the APK index. */
    private String fileDetail(String category, long sizeBytes, String path) {
        String status = editPlan.contains(path) ? "ALTERADO"
            : EditPlan.isEditable(path) ? "EDITÁVEL" : "LEITURA";
        return category + "  •  " + formatBytes(sizeBytes) + "  •  " + status;
    }

    private void enterFolder(String path) {
        folder = path;
        pageLimit = 120;
        indexPageOffset = 0;
        render();
    }

    private void copyPath(String path) {
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) activity.getSystemService(
                android.content.Context.CLIPBOARD_SERVICE);
        if (clipboard != null) clipboard.setPrimaryClip(
            android.content.ClipData.newPlainText("Caminho do arquivo APK", path));
    }

    private void showFolderActions(String label, String path) {
        new android.app.AlertDialog.Builder(activity)
            .setTitle(label)
            .setItems(new String[]{"Abrir pasta", "Copiar caminho"},
                (dialog, selected) -> {
                    if (selected == 0) enterFolder(path);
                    else copyPath(path);
                })
            .setNegativeButton("Fechar", null)
            .show();
    }

    private void showFileActions(String label, String path, String category,
            long sizeBytes, boolean editable) {
        boolean image = ApkImagePreview.supports(path);
        final EditSession menuSession = captureEditSession();
        String[] choices = image
            ? new String[]{"Visualizar imagem", "Ver hexadecimal", "Detalhes técnicos", "Copiar caminho"}
            : editable
                ? new String[]{"Ver texto", "Planejar edição", "Ver hexadecimal",
                    "Detalhes técnicos", "Copiar caminho"}
                : new String[]{"Ver texto", "Ver hexadecimal", "Detalhes técnicos", "Copiar caminho"};
        if (BuildConfig.NATIVE_DISASSEMBLY_ENABLED) {
            String lower=path.toLowerCase(Locale.ROOT);
            boolean elf = lower.endsWith(".so");
            boolean pe = lower.endsWith(".exe")||lower.endsWith(".dll");
            String[] extended = java.util.Arrays.copyOf(choices, choices.length+3+(elf||pe?1:0));
            extended[choices.length] = "Explorar instruções (experimental)";
            if(elf)extended[choices.length+1]="Explorar regiões ELF (experimental)";
            if(pe)extended[choices.length+1]="Explorar regiões PE (experimental)";
            extended[extended.length-2]="Analisar executável (detecção automática)";
            extended[extended.length-1]="Explorar símbolos (experimental)";
            choices = extended;
        }
        final String[] menuChoices = choices;
        android.app.AlertDialog.Builder menu = new android.app.AlertDialog.Builder(activity)
            .setTitle(label);
        // Keep the native action list visible for every file type. The row
        // and technical details already show metadata.
        menu.setItems(menuChoices, (dialog, selected) -> {
                String action = menuChoices[selected];
                if (!isCurrentEditSession(menuSession)
                        || activity.isFinishing() || activity.isDestroyed()) return;
                if ("Visualizar imagem".equals(action)) previewImage(menuSession, path);
                else if ("Ver hexadecimal".equals(action)) previewHex(menuSession, path);
                else if ("Explorar instruções (experimental)".equals(action)) chooseDisassembly(menuSession,path);
                else if ("Explorar regiões ELF (experimental)".equals(action)) previewElfCatalog(menuSession,path);
                else if ("Explorar regiões PE (experimental)".equals(action)) previewPeCatalog(menuSession,path);
                else if ("Analisar executável (detecção automática)".equals(action)) previewExecutableCatalog(menuSession,path);
                else if ("Explorar símbolos (experimental)".equals(action)) previewSymbolCatalog(menuSession,path);
                else if ("Ver texto".equals(action)) preview(path);
                else if ("Planejar edição".equals(action)) planEdit(path);
                else if ("Detalhes técnicos".equals(action)) inspectEntry(path);
                else copyPath(path);
            })
            .setNegativeButton("Fechar", null).show();
    }

    private static String formatBytes(long bytes) {
        if (bytes < 0) return "Tamanho desconhecido";
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.ROOT, "%.1f MB", bytes / 1048576.0);
    }

    public EditPlan getEditPlan() { return editPlan; }

    public void refresh() { render(); }

    private boolean currentDisassembly(EditSession session) {
        return isCurrentEditSession(session) && !activity.isFinishing() && !activity.isDestroyed();
    }

    private void ownDisassemblyDialog(android.app.AlertDialog opened){
        if(disassemblyDialog!=null&&disassemblyDialog!=opened)disassemblyDialog.dismiss();
        disassemblyDialog=opened;
        if(opened!=null)opened.setOnDismissListener(d->{if(disassemblyDialog==opened)disassemblyDialog=null;});
    }

    private <T> void runExecutableTask(EditSession session,java.util.concurrent.Callable<T> task,java.util.function.Consumer<T> deliver){
        runExecutableTask(session,task,deliver,()->true);
    }
    private <T> void runExecutableTask(EditSession session,java.util.concurrent.Callable<T> task,java.util.function.Consumer<T> deliver,java.util.function.BooleanSupplier deliveryAllowed){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!currentDisassembly(session)||!deliveryAllowed.getAsBoolean())return;
        if(!DISASSEMBLY_BUSY.compareAndSet(false,true)){
            new android.app.AlertDialog.Builder(activity).setMessage("Uma análise de instruções já está em andamento.").setPositiveButton("OK",null).show();
            return;
        }
        try{
            Thread worker=new Thread(()->{
                T value=null;
                try{if(!Thread.currentThread().isInterrupted())value=task.call();}catch(Exception|LinkageError|OutOfMemoryError rejected){}
                finally{
                    final T result=value;final Thread owner=Thread.currentThread();
                    try{
                        activity.runOnUiThread(()->{
                            try{
                                if(!currentDisassembly(session)||owner.isInterrupted()||!deliveryAllowed.getAsBoolean())return;
                                if(result!=null)deliver.accept(result);
                                else ownDisassemblyDialog(new android.app.AlertDialog.Builder(activity)
                                    .setTitle("Análise de executável indisponível").setMessage("Entrada inválida, não suportada ou acima do orçamento de memória de "+(ApkElfSnapshot.snapshotLimit()/1024)+" KiB deste dispositivo.")
                                    .setPositiveButton("Fechar",null).show());
                            }finally{if(disassemblyWorker==owner)disassemblyWorker=null;DISASSEMBLY_BUSY.set(false);}
                        });
                    }catch(RuntimeException|Error failure){DISASSEMBLY_BUSY.set(false);throw failure;}
                }
            },"apk-executable-preview");
            disassemblyWorker=worker;worker.start();
        }catch(RuntimeException|Error failure){disassemblyWorker=null;DISASSEMBLY_BUSY.set(false);throw failure;}
    }

    private void previewSymbolCatalog(EditSession session,String path){
        runExecutableTask(session,()->NativeSymbolBackend.openEntry(session.source,path),symbols->
            ownDisassemblyDialog(SymbolExplorerDialog.catalog(activity,symbols,()->currentDisassembly(session),
                (owner,table,start)->previewSymbolPage(session,symbols,owner,table,start))));
    }
    private void previewSymbolPage(EditSession session,NativeSymbolBridge.Session symbols,android.app.AlertDialog owner,int table,long start){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->symbols.page(table,start,SymbolExplorerDialog.PAGE_SIZE),page->
            ownDisassemblyDialog(SymbolExplorerDialog.page(activity,symbols,table,page,()->currentDisassembly(session),
                (from,nextTable,nextStart)->previewSymbolPage(session,symbols,from,nextTable,nextStart),
                (from,selectedTable,selectedStart,selected)->{
                    java.util.function.BooleanSupplier still=()->disassemblyDialog==from&&from.isShowing();
                    if(!still.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
                    runExecutableTask(session,()->symbols.openCandidate(selectedTable,selectedStart,SymbolExplorerDialog.PAGE_SIZE,selected),
                        pagination->showExecutablePagination(session,pagination),still);
                })),active);
    }
    private void previewExecutableCatalog(EditSession session,String path){
        runExecutableTask(session,()->NativeExecutableBackend.openEntry(session.source,path),catalog->
            ownDisassemblyDialog(ExecutableExplorerDialog.show(activity,catalog,()->currentDisassembly(session),
                (executable,format,section,offset,length,state)->previewExecutableWindow(session,executable,format,section,offset,length,state))));
    }
    private void previewExecutableWindow(EditSession session,NativeExecutableBridge.Session executable,int format,int section,long relative,int length,int state){
        runExecutableTask(session,()->ExecutablePagination.open(executable,format,section,relative,length,state),
            pagination->showExecutablePagination(session,pagination));
    }
    private void showExecutablePagination(EditSession session,ExecutablePagination pagination){
        showExecutablePagination(session,pagination,0);
    }
    private void showExecutablePagination(EditSession session,ExecutablePagination pagination,int selectedRow){
        ownDisassemblyDialog(DisassemblyExplorerDialog.showExecutable(activity,pagination,()->currentDisassembly(session),(owner,forward)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->{
                if(forward)pagination.next();else pagination.previous();
                return pagination;
            },updated->showExecutablePagination(session,updated),active);
        },(owner,mode,query)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->pagination.search(mode,query),
                result->showCrossWindowResults(session,pagination,result),active);
        },selectedRow,(owner,row)->previewControlFlow(session,pagination,owner,row),(owner,row)->previewReferences(session,pagination,owner,row),(owner,row)->previewFunctions(session,pagination,owner,row),(owner,row)->previewDataFlow(session,pagination,owner,row),(owner,row)->previewIr(session,pagination,owner,row)));
    }
    private void previewIr(EditSession session,ExecutablePagination pagination,android.app.AlertDialog owner,int selectedRow){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->{
            if(selectedRow<0||selectedRow>=pagination.current().view.lines.size())throw new IllegalArgumentException("missing row");
            NativeIrBridge.Session ir=pagination.ir();
            return new java.util.AbstractMap.SimpleImmutableEntry<>(ir,ir.page(5,selectedRow,0,IrExplorerDialog.PAGE_SIZE));
        },result->showIr(session,pagination,result.getKey(),result.getValue(),selectedRow),active);
    }
    private void showIr(EditSession session,ExecutablePagination pagination,NativeIrBridge.Session ir,NativeIrBridge.Page page,int originalRow){
        ownDisassemblyDialog(IrExplorerDialog.show(activity,pagination.current().view,page,originalRow,()->currentDisassembly(session),(owner,mode,id,start)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->{
                try{return java.util.Optional.of(ir.page(mode,id,start,IrExplorerDialog.PAGE_SIZE));}
                catch(NativeIrBridge.BudgetExceeded limited){return java.util.Optional.<NativeIrBridge.Page>empty();}
            },result->{
                if(result.isPresent())showIr(session,pagination,ir,result.get(),originalRow);
                else IrExplorerDialog.showNotice(owner,"Consulta excedeu o orçamento. As outras consultas continuam disponíveis.");
            },active);
        },(owner,row)->{
            if(disassemblyDialog==owner&&owner.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                showExecutablePagination(session,pagination,row);
        }));
    }
    private void previewDataFlow(EditSession session,ExecutablePagination pagination,android.app.AlertDialog owner,int selectedRow){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->{
            if(selectedRow<0||selectedRow>=pagination.current().view.lines.size())throw new IllegalArgumentException("missing row");
            NativeDataFlowBridge.Session df=pagination.dataFlow();
            return new java.util.AbstractMap.SimpleImmutableEntry<>(df,df.page(2,selectedRow,0,DataFlowExplorerDialog.PAGE_SIZE));
        },result->showDataFlow(session,pagination,result.getKey(),result.getValue(),selectedRow),active);
    }
    private void showDataFlow(EditSession session,ExecutablePagination pagination,NativeDataFlowBridge.Session df,NativeDataFlowBridge.Page page,int originalRow){
        ownDisassemblyDialog(DataFlowExplorerDialog.show(activity,pagination.current().view,page,originalRow,()->currentDisassembly(session),(owner,mode,id,start)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->{
                try{return java.util.Optional.of(df.page(mode,id,start,DataFlowExplorerDialog.PAGE_SIZE));}
                catch(NativeDataFlowBridge.BudgetExceeded limited){return java.util.Optional.<NativeDataFlowBridge.Page>empty();}
            },result->{
                if(result.isPresent())showDataFlow(session,pagination,df,result.get(),originalRow);
                else DataFlowExplorerDialog.showBudgetNotice(owner);
            },active);
        },(owner,row)->{
            if(disassemblyDialog==owner&&owner.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                showExecutablePagination(session,pagination,row);
        }));
    }
    private void previewFunctions(EditSession session,ExecutablePagination pagination,android.app.AlertDialog owner,int selectedRow){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->{
            InteractiveDisassemblyModel.View view=pagination.current().view;
            if(selectedRow<0||selectedRow>=view.lines.size())throw new IllegalArgumentException("missing entry");
            NativeFunctionBridge.Session fn=pagination.functions(new long[]{view.lines.get(selectedRow).address});
            return new java.util.AbstractMap.SimpleImmutableEntry<>(fn,fn.page(1,0,0,FunctionExplorerDialog.PAGE_SIZE));
        },result->showFunctions(session,pagination,result.getKey(),result.getValue(),selectedRow),active);
    }
    private void showFunctions(EditSession session,ExecutablePagination pagination,NativeFunctionBridge.Session fn,NativeFunctionBridge.Page page,int originalRow){
        ownDisassemblyDialog(FunctionExplorerDialog.show(activity,pagination.current().view,page,originalRow,()->currentDisassembly(session),(owner,mode,id,start)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->fn.page(mode,id,start,FunctionExplorerDialog.PAGE_SIZE),
                result->showFunctions(session,pagination,fn,result,originalRow),active);
        },(owner,row)->{
            if(disassemblyDialog==owner&&owner.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                showExecutablePagination(session,pagination,row);
        }));
    }
    private void previewReferences(EditSession session,ExecutablePagination pagination,android.app.AlertDialog owner,int selectedRow){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->{
            NativeReferenceBridge.Session refs=pagination.references();
            NativeReferenceBridge.Page page=refs.page(2,0,selectedRow,0,ReferenceExplorerDialog.PAGE_SIZE);
            return new java.util.AbstractMap.SimpleImmutableEntry<>(refs,page);
        },result->showReferences(session,pagination,result.getKey(),result.getValue(),selectedRow),active);
    }
    private void showReferences(EditSession session,ExecutablePagination pagination,NativeReferenceBridge.Session refs,NativeReferenceBridge.Page page,int originalRow){
        ownDisassemblyDialog(ReferenceExplorerDialog.show(activity,pagination.current().view,page,originalRow,()->currentDisassembly(session),(owner,mode,segment,key,start)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->refs.page(mode,segment,key,start,ReferenceExplorerDialog.PAGE_SIZE),
                result->showReferences(session,pagination,refs,result,originalRow),active);
        },(owner,row)->{
            if(disassemblyDialog==owner&&owner.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                showExecutablePagination(session,pagination,row);
        }));
    }
    private void previewControlFlow(EditSession session,ExecutablePagination pagination,android.app.AlertDialog owner,int selectedRow){
        java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
        if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
        runExecutableTask(session,()->pagination.graph(),graph->
            ownDisassemblyDialog(ControlFlowGraphDialog.show(activity,graph,pagination.current().view,selectedRow,()->currentDisassembly(session),(from,row)->{
                if(disassemblyDialog==from&&from.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                    showExecutablePagination(session,pagination,row);
            })),active);
    }
    private void showCrossWindowResults(EditSession session,ExecutablePagination pagination,CrossWindowInstructionSearch.Result result){
        ownDisassemblyDialog(CrossWindowSearchDialog.show(activity,result,()->currentDisassembly(session),(owner,match)->{
            java.util.function.BooleanSupplier active=()->disassemblyDialog==owner&&owner.isShowing();
            if(!active.getAsBoolean()||!currentDisassembly(session)||DISASSEMBLY_BUSY.get())return;
            runExecutableTask(session,()->pagination.openMatch(match),
                target->showExecutablePagination(session,target,match.rowIndex),active);
        },owner->{
            if(disassemblyDialog==owner&&owner.isShowing()&&currentDisassembly(session)&&!DISASSEMBLY_BUSY.get())
                showExecutablePagination(session,pagination);
        }));
    }
    private void previewPeCatalog(EditSession session,String path){
        runExecutableTask(session,()->NativePeBackend.open(ApkPeSnapshot.read(session.source,path)),catalog->
            ownDisassemblyDialog(PeExplorerDialog.show(activity,catalog,()->currentDisassembly(session),
                (pe,section,offset,length,state)->previewPeWindow(session,pe,section,offset,length,state))));
    }
    private void previewPeWindow(EditSession session,NativePeExplorerBridge.Session pe,int section,long relative,int length,int state){
        runExecutableTask(session,()->pe.window(section,relative,length,state),window->
            ownDisassemblyDialog(DisassemblyExplorerDialog.showPe(activity,window,()->currentDisassembly(session))));
    }
    private void previewElfCatalog(EditSession session,String path){
        runExecutableTask(session,()->NativeElfBackend.open(ApkElfSnapshot.read(session.source,path)),catalog->
            ownDisassemblyDialog(ElfExplorerDialog.show(activity,catalog,()->currentDisassembly(session),
                (elf,section,offset,length,state)->previewElfWindow(session,elf,section,offset,length,state))));
    }

    private void previewElfWindow(EditSession session,NativeElfExplorerBridge.Session elf,int section,long relative,int length,int state){
        runExecutableTask(session,()->elf.window(section,relative,length,state),window->
            ownDisassemblyDialog(DisassemblyExplorerDialog.showElf(activity,window,()->currentDisassembly(session))));
    }

    private void chooseDisassembly(EditSession session,String path) {
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!currentDisassembly(session))return;
        new android.app.AlertDialog.Builder(activity)
            .setTitle("Arquitetura da prévia")
            .setItems(new String[]{"x86","x86-64","ARM32","Thumb","ARM64"},(dialog,selected)->previewDisassembly(session,path,selected+1))
            .setNegativeButton("Cancelar",null).show();
        // Explicit architecture; raw entry prefix is not an ELF code section.
    }

    private void previewDisassembly(EditSession session,String path,int arch) {
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||!currentDisassembly(session))return;
        if(!DISASSEMBLY_BUSY.compareAndSet(false,true)){
            new android.app.AlertDialog.Builder(activity).setMessage("Uma análise de instruções já está em andamento.").setPositiveButton("OK",null).show();
            return;
        }
        try {
            Thread worker=new Thread(()->{
                NativeDisassemblyBackend.Result result=null;
                long entrySize=0;
                int shown=0;
                try {
                    ApkHexPreview.Prefix prefix=ApkHexPreview.readPrefix(session.source,path);
                    byte[] bytes=prefix.bytes();
                    entrySize=prefix.size;shown=bytes.length;
                    if(!Thread.currentThread().isInterrupted())
                        result=NativeDisassemblyBackend.decode(bytes,arch,0);
                } catch(Exception|OutOfMemoryError failure){
                    // Never expose source paths or stale results.
                } finally {
                    final NativeDisassemblyBackend.Result decoded=Thread.currentThread().isInterrupted()?null:result;
                    final long size=entrySize;final int count=shown;
                    final Thread owner=Thread.currentThread();
                    try {
                        activity.runOnUiThread(()->{
                            try {
                                if(!currentDisassembly(session)||owner.isInterrupted())return;
                                if(decoded!=null&&decoded.status==NativeDisassemblyBackend.Status.AVAILABLE){
                                    if(disassemblyDialog!=null)disassemblyDialog.dismiss();
                                    android.app.AlertDialog opened=DisassemblyExplorerDialog.show(activity,decoded.view,size,count,()->currentDisassembly(session));
                                    disassemblyDialog=opened;
                                    if(opened!=null)opened.setOnDismissListener(d->{if(disassemblyDialog==opened)disassemblyDialog=null;});
                                }else{
                                    new android.app.AlertDialog.Builder(activity).setTitle("Análise indisponível")
                                        .setMessage(decoded==null?"Não foi possível ler a entrada.":"Entrada vazia, alinhamento inválido ou motor indisponível: "+decoded.status)
                                        .setPositiveButton("OK",null).show();
                                }
                            } finally {
                                if(disassemblyWorker==owner)disassemblyWorker=null;
                                DISASSEMBLY_BUSY.set(false);
                            }
                        });
                    } catch(RuntimeException|Error deliveryFailure){DISASSEMBLY_BUSY.set(false);throw deliveryFailure;}
                }
            },"apk-disassembly-preview");
            disassemblyWorker=worker;
            worker.start();
        } catch(RuntimeException|Error failure){disassemblyWorker=null;DISASSEMBLY_BUSY.set(false);throw failure;}
    }

    private void previewHex(EditSession session, String path) {
        if (!HEX_PREVIEW_BUSY.compareAndSet(false, true)) {
            new android.app.AlertDialog.Builder(activity)
                .setMessage("Uma prévia hexadecimal já está sendo processada.")
                .setPositiveButton("OK", null).show();
            return;
        }
        try {
            new Thread(() -> {
                ApkHexPreview.Result decoded = null;
                String error = null;
                try { decoded = ApkHexPreview.read(session.source, path); }
                catch (Exception failure) { error = failure.getMessage(); }
                final ApkHexPreview.Result result = decoded;
                final String message = error;
                activity.runOnUiThread(() -> {
                    try {
                        showForCurrentSession(session, () -> {
                            if (result == null) {
                                new android.app.AlertDialog.Builder(activity)
                                    .setTitle("Prévia indisponível")
                                    .setMessage(message == null ? "Entrada inválida." : message)
                                    .setPositiveButton("OK", null).show();
                                return;
                            }
                            LinearLayout content = new LinearLayout(activity);
                            content.setOrientation(LinearLayout.VERTICAL);
                            TextView info = new TextView(activity);
                            info.setText(result.shown + " de " + result.size
                                + " bytes • offsets da entrada\n"
                                + (result.truncated
                                    ? "Prévia parcial; CRC completo não verificado."
                                    : "Entrada completa; CRC verificado."));
                            info.setPadding(16, 12, 16, 12);
                            content.addView(info);
                            ScrollView vertical = new ScrollView(activity);
                            HorizontalScrollView horizontal = new HorizontalScrollView(activity);
                            TextView dump = new TextView(activity);
                            dump.setTypeface(android.graphics.Typeface.MONOSPACE);
                            dump.setTextSize(12);
                            dump.setTextColor(NegrescoTheme.TEXT);
                            dump.setTextIsSelectable(true);
                            dump.setText(result.shown == 0 ? "Entrada vazia" : result.dump);
                            dump.setPadding(16, 12, 16, 12);
                            horizontal.addView(dump);
                            vertical.addView(horizontal);
                            content.addView(vertical, new LinearLayout.LayoutParams(-1,
                                NegrescoTheme.dp(activity, 260)));
                            new android.app.AlertDialog.Builder(activity)
                                .setTitle("Prévia hexadecimal")
                                .setView(content)
                                .setPositiveButton("Fechar", null).show();
                        });
                    } finally { HEX_PREVIEW_BUSY.set(false); }
                });
            }, "apk-hex-preview").start();
        } catch (RuntimeException failure) {
            HEX_PREVIEW_BUSY.set(false);
            throw failure;
        }
    }

    private void previewImage(EditSession session, String path) {
        if (!isCurrentEditSession(session) || activity.isFinishing() || activity.isDestroyed())
            return;
        if (!IMAGE_PREVIEW_BUSY.compareAndSet(false, true)) {
            new android.app.AlertDialog.Builder(activity)
                .setMessage("Uma prévia já está sendo processada.")
                .setPositiveButton("OK", null).show();
            return;
        }
        try {
            new Thread(() -> {
                ApkImagePreview.Result decoded = null;
                String error = null;
                try { decoded = ApkImagePreview.read(session.source, path); }
                catch (Exception failure) { error = failure.getMessage(); }
                catch (OutOfMemoryError failure) { error = "Memória insuficiente para a prévia."; }
                final ApkImagePreview.Result result = decoded;
                final String message = error;
                activity.runOnUiThread(() -> {
                    try {
                        boolean shown = showForCurrentSession(session, () -> {
                            if (result == null) {
                                new android.app.AlertDialog.Builder(activity)
                                    .setTitle("Prévia indisponível")
                                    .setMessage(message == null ? "Imagem inválida." : message)
                                    .setPositiveButton("OK", null).show();
                                return;
                            }
                            LinearLayout content = new LinearLayout(activity);
                            content.setOrientation(LinearLayout.VERTICAL);
                            TextView info = new TextView(activity);
                            info.setText(result.width + " × " + result.height + " px • "
                                + result.mime + "\nPrévia estática, somente leitura");
                            info.setPadding(16, 12, 16, 12);
                            content.addView(info);
                            android.widget.ImageView view = new android.widget.ImageView(activity);
                            view.setScaleType(android.widget.ImageView.ScaleType.FIT_CENTER);
                            view.setImageBitmap(result.bitmap);
                            view.setContentDescription("Imagem do APK: " + path);
                            content.addView(view, new LinearLayout.LayoutParams(-1,
                                NegrescoTheme.dp(activity, 240)));
                            new android.app.AlertDialog.Builder(activity)
                                .setTitle("Prévia da imagem")
                                .setView(content)
                                .setPositiveButton("Fechar", null).show();
                        });
                        if (!shown && result != null) result.bitmap.recycle();
                    } finally { IMAGE_PREVIEW_BUSY.set(false); }
                });
            }, "apk-image-preview").start();
        } catch (RuntimeException failure) {
            IMAGE_PREVIEW_BUSY.set(false);
            throw failure;
        }
    }

    private void inspectEntry(String path) {
        if (apkFile == null || !apkFile.isFile()) return;
        final EditSession session = captureEditSession();
        final java.io.File source = session.source;
        new Thread(() -> {
            String details;
            try { details = ApkEntryInspector.inspect(source, path); }
            catch (Exception error) { details = "Inspeção indisponível: " + error.getMessage(); }
            final String message = details;
            activity.runOnUiThread(() -> showForCurrentSession(session, () ->
                new android.app.AlertDialog.Builder(activity)
                    .setTitle("Propriedades do arquivo")
                    .setMessage(message)
                    .setPositiveButton("Fechar", null)
                    .setNeutralButton("Copiar dados", (dialog, which) -> {
                        android.content.ClipboardManager clipboard =
                            (android.content.ClipboardManager) activity.getSystemService(
                                android.content.Context.CLIPBOARD_SERVICE);
                        if (clipboard != null) clipboard.setPrimaryClip(
                            android.content.ClipData.newPlainText("Dados do arquivo", message));
                    }).show()));
        }).start();
    }

    private void planEdit(String path) {
        if (!EditPlan.isEditable(path)) {
            new android.app.AlertDialog.Builder(activity).setMessage("Edição textual ainda não suportada para este formato.").setPositiveButton("OK", null).show();
            return;
        }
        if (apkFile == null || !apkFile.isFile()) return;
        final EditSession session = captureEditSession();
        final java.io.File source = session.source;
        new Thread(() -> {
            String original;
            try { original = ApkPreview.readText(source, path); }
            catch (Exception error) {
                activity.runOnUiThread(() -> showForCurrentSession(session, () ->
                    new android.app.AlertDialog.Builder(activity)
                        .setMessage(error.getMessage())
                        .setPositiveButton("OK", null).show()));
                return;
            }
            activity.runOnUiThread(() -> {
                // The import might have committed while the worker read ZIP.
                // In that case never present an editor for the old project.
                if (!isCurrentEditSession(session)
                        || activity.isFinishing() || activity.isDestroyed()) return;
                EditText editor = new EditText(activity);
                editor.setText(editPlan.contains(path) ? editPlan.get(path) : original);
                editor.setTextColor(NegrescoTheme.TEXT);
                editor.setBackground(NegrescoTheme.panel(activity));
                editor.setPadding(NegrescoTheme.dp(activity, 14), NegrescoTheme.dp(activity, 14),
                    NegrescoTheme.dp(activity, 14), NegrescoTheme.dp(activity, 14));
                editor.setHorizontallyScrolling(true);
                editor.setTypeface(android.graphics.Typeface.MONOSPACE);
                editor.setMinLines(9);
                editor.setMaxLines(18);
                editor.setTextSize(13);
                new android.app.AlertDialog.Builder(activity)
                    .setTitle("Planejar alteração: " + path)
                    .setMessage("Esta edição será mantida apenas na sessão atual. "
                        + "O APK original não será alterado. "
                        + "Se o Android encerrar o aplicativo, alterações ainda não exportadas "
                        + "podem ser perdidas.")
                    .setView(editor)
                    .setNegativeButton("Cancelar", null)
                    .setPositiveButton("Salvar no plano", (dialog, which) -> {
                        try {
                            String replacement = editor.getText().toString();
                            // Re-check when saving: a new APK might have
                            // opened while the old edit dialog was visible.
                            EditPlan.EditResult result =
                                applyTextEditForSession(session, path, original, replacement);
                            render();
                            String title;
                            String description;
                            switch (result) {
                                case ADDED:
                                case UPDATED:
                                    title = "Alteração registrada";
                                    description = "A edição está no plano temporário.";
                                    break;
                                case REMOVED:
                                    title = "Alteração desfeita";
                                    description = "O texto voltou ao original e a edição "
                                        + "deste arquivo foi retirada do plano.";
                                    break;
                                default:
                                    title = "Nenhuma alteração";
                                    description = "O texto é igual ao original ou à edição "
                                        + "que já estava no plano.";
                                    break;
                            }
                            new android.app.AlertDialog.Builder(activity)
                                .setTitle(title)
                                .setMessage(description + "\n\nItens no plano: " + editPlan.size()
                                    + "\nO plano fica apenas na memória da sessão.")
                                .setPositiveButton("OK", null).show();
                        } catch (Exception error) {
                            new android.app.AlertDialog.Builder(activity).setMessage(error.getMessage()).setPositiveButton("OK", null).show();
                        }
                    }).show();
            });
        }).start();
    }

    private void preview(String path) {
        if (apkFile == null || !apkFile.exists()) {
            new android.app.AlertDialog.Builder(activity).setMessage("APK temporário indisponível. Analise o arquivo novamente.").setPositiveButton("OK", null).show();
            return;
        }
        final EditSession session = captureEditSession();
        final java.io.File source = session.source;
        new Thread(() -> {
            String value;
            try { value = ApkPreview.readText(source, path); }
            catch (Exception error) { value = "Não foi possível visualizar: " + error.getMessage(); }
            final String text = value;
            activity.runOnUiThread(() -> showForCurrentSession(session, () -> {
                ScrollView scroll = new ScrollView(activity);
                TextView content = new TextView(activity);
                content.setText(text);
                content.setTextColor(NegrescoTheme.TEXT);
                content.setTypeface(android.graphics.Typeface.MONOSPACE);
                content.setTextSize(13);
                content.setBackgroundColor(NegrescoTheme.BACKGROUND);
                content.setTextIsSelectable(true);
                content.setPadding(24, 20, 24, 20);
                scroll.addView(content);
                new android.app.AlertDialog.Builder(activity).setTitle(path).setView(scroll).setPositiveButton("Fechar", null).show();
            }));
        }).start();
    }

    private TextView item(String value) {
        TextView view = new TextView(activity);
        android.text.SpannableString formatted = new android.text.SpannableString(value);
        int separator = value.indexOf('\n');
        if (separator >= 0) {
            formatted.setSpan(new android.text.style.ForegroundColorSpan(NegrescoTheme.MUTED),
                separator + 1, value.length(), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            formatted.setSpan(new android.text.style.RelativeSizeSpan(0.82f),
                separator + 1, value.length(), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        if (value.startsWith("▸")) {
            formatted.setSpan(new android.text.style.ForegroundColorSpan(NegrescoTheme.ACCENT),
                0, Math.min(1, value.length()), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        view.setText(formatted);
        // Native scalable glyphs approximate the approved blue folder/file list.
        // Keep the original text prefixes and click listeners for accessibility
        // and for the proven SQLite/legacy navigation test contracts.
        int glyph = value.startsWith("▸  ") ? R.drawable.ic_p7_folder
            : (value.contains("\n") ? R.drawable.ic_p7_file : 0);
        if (glyph != 0) {
            android.graphics.drawable.Drawable icon = activity.getDrawable(glyph);
            if (icon != null) {
                int extent = NegrescoTheme.dp(activity, 24);
                icon.setBounds(0, 0, extent, extent);
                view.setCompoundDrawables(icon, null, null, null);
                view.setCompoundDrawablePadding(NegrescoTheme.dp(activity, 12));
            }
        }
        view.setTextColor(NegrescoTheme.TEXT);
        view.setTextSize(14 * NegrescoTheme.FONT_SCALE);
        view.setLineSpacing(NegrescoTheme.dp(activity, 3), 1f);
        view.setMinHeight(NegrescoTheme.dp(activity, 51));
        view.setPadding(NegrescoTheme.dp(activity, 8), NegrescoTheme.dp(activity, 9),
            NegrescoTheme.dp(activity, 8), NegrescoTheme.dp(activity, 9));
        // Flat rows with subtle separators reproduce the file list rather
        // than stacking oversized rounded action cards.
        android.graphics.drawable.GradientDrawable row =
            new android.graphics.drawable.GradientDrawable();
        row.setColor(NegrescoTheme.BACKGROUND);
        row.setStroke(NegrescoTheme.dp(activity, 1), NegrescoTheme.BORDER);
        row.setCornerRadius(NegrescoTheme.dp(activity, 5));
        view.setBackground(row);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.bottomMargin = NegrescoTheme.dp(activity, 2);
        view.setLayoutParams(params);
        return view;
    }
}
