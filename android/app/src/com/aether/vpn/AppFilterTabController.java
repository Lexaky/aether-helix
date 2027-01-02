package com.aether.vpn;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Handler;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.LruCache;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Self-contained UI & async PackageManager controller for the "Приложения" (Per-App VPN Split) tab.
 * Supports Blacklist ("не прогонять выбранные через VPN") and Whitelist ("только выбранные через VPN")
 * with independent persisted package sets, instant search, system-app filter, virtualized ListView,
 * and bounded async icon caching.
 */
final class AppFilterTabController {
    interface HostCallbacks {
        void onAppFilterSummaryChanged(String mode, int selectedCount);
        void onRequestReconnectToApplyAppFilter();
    }

    private static final class AppItem {
        final String packageName;
        final String label;
        final String labelLower;
        final String packageLower;
        final boolean isHiddenSystem;
        final boolean hasInternet;
        final ApplicationInfo appInfo;

        AppItem(String packageName, String label, boolean isHiddenSystem, boolean hasInternet, ApplicationInfo appInfo) {
            this.packageName = packageName;
            this.label = label;
            this.labelLower = label.toLowerCase(Locale.ROOT);
            this.packageLower = packageName.toLowerCase(Locale.US);
            this.isHiddenSystem = isHiddenSystem;
            this.hasInternet = hasInternet;
            this.appInfo = appInfo;
        }
    }

    private static final class RowHolder {
        ImageView icon;
        TextView name;
        TextView pkg;
        TextView badge;
        CheckBox cb;
        String boundPkg;
    }

    private final Activity activity;
    private final Handler uiHandler;
    private final ExecutorService storeExec;
    private final HostCallbacks callbacks;

    private final ExecutorService appsExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-apps-scan");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService iconExec = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "aether-apps-icon");
        t.setDaemon(true);
        return t;
    });
    private final LruCache<String, Drawable> iconCache = new LruCache<>(160);

    private String currentMode = AetherConfigStore.APP_FILTER_BLACKLIST;
    private final Set<String> blacklist = new LinkedHashSet<>();
    private final Set<String> whitelist = new LinkedHashSet<>();
    private final List<AppItem> allApps = new ArrayList<>();
    private final List<AppItem> visibleApps = new ArrayList<>();

    private boolean prefsLoaded = false;
    private boolean appsLoaded = false;
    private boolean appsLoading = false;
    private boolean showSystemApps = false;
    private boolean strictModeActive = false;
    private boolean splitTunnelActive = AetherConfigStore.DEFAULT_SPLIT_TUNNEL;
    private boolean vpnActive = false;
    private boolean pendingReconnectApply = false;
    private String searchQuery = "";

    private LinearLayout rootView;
    private TextView tvStrictBanner;
    private Button btnApplyReconnect;
    private Button btnModeBlacklist;
    private Button btnModeWhitelist;
    private TextView tvModeDesc;
    private EditText etSearch;
    private CheckBox cbShowSystem;
    private TextView tvSummary;
    private TextView tvEmptyOrLoading;
    private ListView lvApps;
    private AppListAdapter adapter;

    AppFilterTabController(Activity activity, Handler uiHandler, ExecutorService storeExec, HostCallbacks callbacks) {
        this.activity = activity;
        this.uiHandler = uiHandler;
        this.storeExec = storeExec;
        this.callbacks = callbacks;
    }

    private int dp(int v) {
        return Math.round(v * activity.getResources().getDisplayMetrics().density);
    }

    private GradientDrawable roundedBg(int color, int radiusDp, int strokeColor) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) {
            d.setStroke(dp(1), strokeColor);
        }
        return d;
    }

    View buildView() {
        rootView = new LinearLayout(activity);
        rootView.setOrientation(LinearLayout.VERTICAL);
        rootView.setPadding(dp(14), dp(4), dp(14), dp(10));

        // StrictMode override warning (hidden unless strict_mode=true)
        tvStrictBanner = new TextView(activity);
        tvStrictBanner.setText("⚠ StrictMode активен: фильтр приложений отключён (весь трафик идёт строго через VPN).");
        tvStrictBanner.setTextColor(Color.parseColor("#FDE68A"));
        tvStrictBanner.setTextSize(12);
        tvStrictBanner.setPadding(dp(10), dp(8), dp(10), dp(8));
        tvStrictBanner.setBackground(roundedBg(Color.parseColor("#451A03"), 10, Color.parseColor("#B45309")));
        LinearLayout.LayoutParams sbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sbLp.bottomMargin = dp(8);
        tvStrictBanner.setLayoutParams(sbLp);
        tvStrictBanner.setVisibility(View.GONE);
        rootView.addView(tvStrictBanner);

        // One-tap reconnect banner when user edits app filter while VPN is already connected
        btnApplyReconnect = new Button(activity);
        btnApplyReconnect.setText("Применить изменения и переподключить VPN");
        btnApplyReconnect.setTextColor(Color.parseColor("#FFFFFF"));
        btnApplyReconnect.setTextSize(13);
        btnApplyReconnect.setTypeface(Typeface.DEFAULT_BOLD);
        btnApplyReconnect.setAllCaps(false);
        btnApplyReconnect.setBackground(roundedBg(Color.parseColor("#0D9488"), 10, Color.parseColor("#14B8A6")));
        btnApplyReconnect.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams arLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        arLp.bottomMargin = dp(8);
        btnApplyReconnect.setLayoutParams(arLp);
        btnApplyReconnect.setVisibility(View.GONE);
        btnApplyReconnect.setOnClickListener(v -> {
            if (isEmptyWhitelist() && !strictModeActive) {
                Toast.makeText(activity, "Режим Whitelist: выберите хотя бы одно приложение", Toast.LENGTH_LONG).show();
                return;
            }
            pendingReconnectApply = false;
            updateReconnectBanner();
            if (callbacks != null) {
                callbacks.onRequestReconnectToApplyAppFilter();
            }
        });
        rootView.addView(btnApplyReconnect);

        // Mode selector card
        LinearLayout modeCard = new LinearLayout(activity);
        modeCard.setOrientation(LinearLayout.VERTICAL);
        modeCard.setBackground(roundedBg(Color.parseColor("#111827"), 12, Color.parseColor("#1F2937")));
        modeCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams mcLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        mcLp.bottomMargin = dp(8);
        modeCard.setLayoutParams(mcLp);

        LinearLayout modeRow = new LinearLayout(activity);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        modeRow.setBackground(roundedBg(Color.parseColor("#0B1120"), 10, Color.parseColor("#1E293B")));
        modeRow.setPadding(dp(3), dp(3), dp(3), dp(3));

        btnModeBlacklist = new Button(activity);
        btnModeBlacklist.setText("Blacklist (обход VPN)");
        btnModeBlacklist.setTextSize(12);
        btnModeBlacklist.setTypeface(Typeface.DEFAULT_BOLD);
        btnModeBlacklist.setAllCaps(false);
        btnModeBlacklist.setPadding(dp(8), dp(8), dp(8), dp(8));
        btnModeBlacklist.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        btnModeBlacklist.setOnClickListener(v -> switchMode(AetherConfigStore.APP_FILTER_BLACKLIST));

        btnModeWhitelist = new Button(activity);
        btnModeWhitelist.setText("Whitelist (только VPN)");
        btnModeWhitelist.setTextSize(12);
        btnModeWhitelist.setTypeface(Typeface.DEFAULT_BOLD);
        btnModeWhitelist.setAllCaps(false);
        btnModeWhitelist.setPadding(dp(8), dp(8), dp(8), dp(8));
        btnModeWhitelist.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        btnModeWhitelist.setOnClickListener(v -> switchMode(AetherConfigStore.APP_FILTER_WHITELIST));

        modeRow.addView(btnModeBlacklist);
        modeRow.addView(btnModeWhitelist);
        modeCard.addView(modeRow);

        tvModeDesc = new TextView(activity);
        tvModeDesc.setTextSize(11);
        tvModeDesc.setPadding(dp(2), dp(7), dp(2), 0);
        modeCard.addView(tvModeDesc);

        rootView.addView(modeCard);

        // Search & filter controls
        LinearLayout searchCard = new LinearLayout(activity);
        searchCard.setOrientation(LinearLayout.VERTICAL);
        searchCard.setBackground(roundedBg(Color.parseColor("#111827"), 12, Color.parseColor("#1F2937")));
        searchCard.setPadding(dp(12), dp(10), dp(12), dp(8));
        LinearLayout.LayoutParams scLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        scLp.bottomMargin = dp(8);
        searchCard.setLayoutParams(scLp);

        etSearch = new EditText(activity);
        etSearch.setHint("Поиск по названию или пакету...");
        etSearch.setHintTextColor(Color.parseColor("#64748B"));
        etSearch.setTextColor(Color.parseColor("#F8FAFC"));
        etSearch.setTextSize(13);
        etSearch.setSingleLine(true);
        etSearch.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        etSearch.setBackground(roundedBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        etSearch.setPadding(dp(10), dp(8), dp(10), dp(8));
        etSearch.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                searchQuery = s != null ? s.toString().trim().toLowerCase(Locale.ROOT) : "";
                rebuildVisibleList(false);
            }

            @Override
            public void afterTextChanged(Editable s) {}
        });
        searchCard.addView(etSearch);

        LinearLayout ctrlRow = new LinearLayout(activity);
        ctrlRow.setOrientation(LinearLayout.HORIZONTAL);
        ctrlRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams crLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        crLp.topMargin = dp(6);
        ctrlRow.setLayoutParams(crLp);

        cbShowSystem = new CheckBox(activity);
        cbShowSystem.setText("Системные");
        cbShowSystem.setTextColor(Color.parseColor("#CBD5E1"));
        cbShowSystem.setTextSize(12);
        cbShowSystem.setButtonTintList(ColorStateList.valueOf(Color.parseColor("#38BDF8")));
        cbShowSystem.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        cbShowSystem.setOnCheckedChangeListener((buttonView, isChecked) -> {
            showSystemApps = isChecked;
            rebuildVisibleList(false);
        });
        ctrlRow.addView(cbShowSystem);

        Button btnClear = makeMiniBtn("Сбросить", "#334155", "#FCA5A5");
        LinearLayout.LayoutParams clLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        clLp.rightMargin = dp(6);
        btnClear.setLayoutParams(clLp);
        btnClear.setOnClickListener(v -> clearCurrentSelection());
        ctrlRow.addView(btnClear);

        Button btnReload = makeMiniBtn("Обновить", "#1E293B", "#7DD3FC");
        btnReload.setOnClickListener(v -> loadInstalledAppsAsync(true));
        ctrlRow.addView(btnReload);

        searchCard.addView(ctrlRow);

        tvSummary = new TextView(activity);
        tvSummary.setTextColor(Color.parseColor("#94A3B8"));
        tvSummary.setTextSize(11);
        tvSummary.setPadding(dp(2), dp(4), dp(2), 0);
        searchCard.addView(tvSummary);

        rootView.addView(searchCard);

        // Loading / empty state label
        tvEmptyOrLoading = new TextView(activity);
        tvEmptyOrLoading.setText("Загрузка списка приложений...");
        tvEmptyOrLoading.setTextColor(Color.parseColor("#94A3B8"));
        tvEmptyOrLoading.setTextSize(13);
        tvEmptyOrLoading.setGravity(Gravity.CENTER);
        tvEmptyOrLoading.setPadding(dp(16), dp(24), dp(16), dp(24));
        rootView.addView(tvEmptyOrLoading);

        // Virtualized ListView of installed applications with checkboxes
        lvApps = new ListView(activity);
        lvApps.setDivider(new ColorDrawable(Color.parseColor("#1E293B")));
        lvApps.setDividerHeight(dp(1));
        lvApps.setBackground(roundedBg(Color.parseColor("#111827"), 12, Color.parseColor("#1F2937")));
        lvApps.setFastScrollEnabled(true);
        lvApps.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        adapter = new AppListAdapter();
        lvApps.setAdapter(adapter);
        lvApps.setVisibility(View.GONE);
        rootView.addView(lvApps);

        refreshHeaderUi();
        return rootView;
    }

    private Button makeMiniBtn(String text, String bgHex, String fgHex) {
        Button b = new Button(activity);
        b.setText(text);
        b.setTextColor(Color.parseColor(fgHex));
        b.setTextSize(11);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setBackground(roundedBg(Color.parseColor(bgHex), 8, Color.parseColor("#334155")));
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        return b;
    }

    void loadSavedPrefsAsync() {
        final Context appCtx = activity.getApplicationContext();
        storeExec.execute(() -> {
            final String mode = AetherConfigStore.getAppFilterMode(appCtx);
            final Set<String> bl = AetherConfigStore.getAppFilterPackages(appCtx, AetherConfigStore.APP_FILTER_BLACKLIST);
            final Set<String> wl = AetherConfigStore.getAppFilterPackages(appCtx, AetherConfigStore.APP_FILTER_WHITELIST);
            uiHandler.post(() -> {
                if (activity.isFinishing() || activity.isDestroyed()) return;
                currentMode = mode;
                blacklist.clear();
                blacklist.addAll(bl);
                whitelist.clear();
                whitelist.addAll(wl);
                prefsLoaded = true;
                refreshHeaderUi();
                if (appsLoaded) {
                    rebuildVisibleList(true);
                }
            });
        });
    }

    void onTabOpened() {
        if (!appsLoaded && !appsLoading) {
            loadInstalledAppsAsync(false);
        }
    }

    void updatePolicyContext(boolean strictMode, boolean splitTunnel) {
        strictModeActive = strictMode;
        splitTunnelActive = splitTunnel;
        if (tvStrictBanner != null) {
            tvStrictBanner.setVisibility(strictMode ? View.VISIBLE : View.GONE);
        }
        refreshHeaderUi();
    }

    void updateVpnActiveState(boolean active) {
        vpnActive = active;
        if (!active) {
            pendingReconnectApply = false;
        }
        updateReconnectBanner();
    }

    void markReconnectApplied() {
        pendingReconnectApply = false;
        updateReconnectBanner();
    }

    boolean isEmptyWhitelist() {
        return AetherConfigStore.APP_FILTER_WHITELIST.equals(currentMode) && whitelist.isEmpty();
    }

    private Set<String> activeSet() {
        return AetherConfigStore.APP_FILTER_WHITELIST.equals(currentMode) ? whitelist : blacklist;
    }

    private void switchMode(String newMode) {
        String norm = VpnLifecycleController.normalizeAppFilterMode(newMode);
        if (norm.equals(currentMode)) {
            return;
        }
        currentMode = norm;
        final Context appCtx = activity.getApplicationContext();
        storeExec.execute(() -> AetherConfigStore.setAppFilterMode(appCtx, norm));
        if (vpnActive) {
            pendingReconnectApply = true;
        }
        refreshHeaderUi();
        rebuildVisibleList(true);
    }

    private void togglePackage(String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        Set<String> set = activeSet();
        if (set.contains(pkg)) {
            set.remove(pkg);
        } else {
            if (set.size() >= VpnLifecycleController.MAX_APP_FILTER_PACKAGES) {
                Toast.makeText(activity, "Достигнут лимит выбранных приложений", Toast.LENGTH_SHORT).show();
                return;
            }
            set.add(pkg);
        }
        persistCurrentSet();
        if (vpnActive) {
            pendingReconnectApply = true;
        }
        refreshHeaderUi();
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
    }

    private void clearCurrentSelection() {
        Set<String> set = activeSet();
        if (set.isEmpty()) {
            return;
        }
        set.clear();
        persistCurrentSet();
        if (vpnActive) {
            pendingReconnectApply = true;
        }
        refreshHeaderUi();
        rebuildVisibleList(true);
        Toast.makeText(activity, "Список очищен", Toast.LENGTH_SHORT).show();
    }

    private void persistCurrentSet() {
        final Context appCtx = activity.getApplicationContext();
        final String mode = currentMode;
        final List<String> snapshot = new ArrayList<>(activeSet());
        storeExec.execute(() -> AetherConfigStore.setAppFilterPackages(appCtx, mode, snapshot));
    }

    private void updateReconnectBanner() {
        if (btnApplyReconnect == null) return;
        btnApplyReconnect.setVisibility((vpnActive && pendingReconnectApply && !strictModeActive) ? View.VISIBLE : View.GONE);
    }

    private void refreshHeaderUi() {
        boolean isWl = AetherConfigStore.APP_FILTER_WHITELIST.equals(currentMode);
        int count = activeSet().size();

        if (btnModeBlacklist != null && btnModeWhitelist != null) {
            if (isWl) {
                btnModeBlacklist.setBackground(roundedBg(Color.TRANSPARENT, 8, 0));
                btnModeBlacklist.setTextColor(Color.parseColor("#94A3B8"));
                btnModeWhitelist.setBackground(roundedBg(Color.parseColor("#0369A1"), 8, Color.parseColor("#38BDF8")));
                btnModeWhitelist.setTextColor(Color.parseColor("#FFFFFF"));
            } else {
                btnModeBlacklist.setBackground(roundedBg(Color.parseColor("#0F766E"), 8, Color.parseColor("#2DD4BF")));
                btnModeBlacklist.setTextColor(Color.parseColor("#FFFFFF"));
                btnModeWhitelist.setBackground(roundedBg(Color.TRANSPARENT, 8, 0));
                btnModeWhitelist.setTextColor(Color.parseColor("#94A3B8"));
            }
        }

        if (tvModeDesc != null) {
            if (isWl) {
                if (count == 0) {
                    tvModeDesc.setText("⚠ Whitelist: отметьте хотя бы 1 приложение — через VPN пойдут ТОЛЬКО выбранные, остальные напрямую.");
                    tvModeDesc.setTextColor(Color.parseColor("#FDE68A"));
                } else {
                    tvModeDesc.setText("Whitelist: через VPN идут ТОЛЬКО отмеченные приложения (" + count + "), все остальные — напрямую.");
                    tvModeDesc.setTextColor(Color.parseColor("#7DD3FC"));
                }
            } else {
                String ruNote = (splitTunnelActive && !strictModeActive)
                        ? " (+ встроенный обход РФ/банков/LAN)"
                        : "";
                tvModeDesc.setText("Blacklist: отмеченные приложения (" + count + ") идут напрямую в обход VPN, остальные — через VPN" + ruNote + ".");
                tvModeDesc.setTextColor(Color.parseColor("#94A3B8"));
            }
        }

        updateSummaryLine();
        updateReconnectBanner();
        if (callbacks != null && prefsLoaded) {
            callbacks.onAppFilterSummaryChanged(currentMode, count);
        }
    }

    private void updateSummaryLine() {
        if (tvSummary == null) return;
        int count = activeSet().size();
        String modeTag = AetherConfigStore.APP_FILTER_WHITELIST.equals(currentMode) ? "Whitelist" : "Blacklist";
        if (!appsLoaded) {
            tvSummary.setText(modeTag + ": выбрано " + count);
        } else {
            tvSummary.setText(modeTag + ": выбрано " + count + " · показано " + visibleApps.size() + " из " + allApps.size());
        }
    }

    private void loadInstalledAppsAsync(boolean forceReload) {
        if (appsLoading) return;
        if (appsLoaded && !forceReload) return;
        appsLoading = true;
        if (tvEmptyOrLoading != null) {
            tvEmptyOrLoading.setText("Загрузка списка приложений...");
            tvEmptyOrLoading.setVisibility(View.VISIBLE);
        }
        if (lvApps != null && !appsLoaded) {
            lvApps.setVisibility(View.GONE);
        }

        final Context appCtx = activity.getApplicationContext();
        final String selfPkg = appCtx.getPackageName();
        final Set<String> keepSelected = new LinkedHashSet<>();
        keepSelected.addAll(blacklist);
        keepSelected.addAll(whitelist);

        appsExec.execute(() -> {
            PackageManager pm = appCtx.getPackageManager();
            List<PackageInfo> pkgs = queryInstalledPackages(pm);
            List<AppItem> scanned = new ArrayList<>(pkgs.size());
            for (PackageInfo pi : pkgs) {
                if (pi == null || pi.packageName == null || pi.applicationInfo == null) continue;
                String pkg = pi.packageName;
                if (pkg.equals(selfPkg)) continue; // Never allow selecting our own VPN app

                boolean hasInternet = false;
                if (pi.requestedPermissions != null) {
                    for (String perm : pi.requestedPermissions) {
                        if (Manifest.permission.INTERNET.equals(perm)) {
                            hasInternet = true;
                            break;
                        }
                    }
                }
                boolean hasLauncher = false;
                try {
                    hasLauncher = pm.getLaunchIntentForPackage(pkg) != null;
                } catch (Exception ignored) {}

                boolean isSelected = keepSelected.contains(pkg);
                if (!hasLauncher && !hasInternet && !isSelected) {
                    continue;
                }

                ApplicationInfo ai = pi.applicationInfo;
                boolean isSystemFlag = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                // Preinstalled launchable apps (Chrome, YouTube, Gmail, Play Store, etc.) stay visible by default;
                // only non-launchable system services/daemons are tucked behind the "Системные" checkbox.
                boolean isHiddenSystem = isSystemFlag && !hasLauncher;

                CharSequence rawLabel = null;
                try {
                    rawLabel = pm.getApplicationLabel(ai);
                } catch (Exception ignored) {}
                String label = (rawLabel != null && rawLabel.length() > 0) ? rawLabel.toString().trim() : pkg;
                scanned.add(new AppItem(pkg, label, isHiddenSystem, hasInternet, ai));
            }

            uiHandler.post(() -> {
                appsLoading = false;
                if (activity.isFinishing() || activity.isDestroyed()) return;
                allApps.clear();
                allApps.addAll(scanned);
                appsLoaded = true;
                rebuildVisibleList(true);
            });
        });
    }

    @SuppressWarnings("deprecation")
    private static List<PackageInfo> queryInstalledPackages(PackageManager pm) {
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                return Api33PackageHelper.getInstalledPackages(pm);
            }
            return pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Exception e) {
            return Collections.emptyList();
        }
    }

    private static final class Api33PackageHelper {
        static List<PackageInfo> getInstalledPackages(PackageManager pm) {
            return pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS));
        }
    }

    private void rebuildVisibleList(boolean sortSelectedFirst) {
        if (!appsLoaded) {
            updateSummaryLine();
            return;
        }
        Set<String> active = activeSet();
        String q = searchQuery != null ? searchQuery : "";

        if (sortSelectedFirst) {
            allApps.sort(new Comparator<AppItem>() {
                @Override
                public int compare(AppItem a, AppItem b) {
                    boolean sa = active.contains(a.packageName);
                    boolean sb = active.contains(b.packageName);
                    if (sa != sb) return sa ? -1 : 1;
                    if (a.isHiddenSystem != b.isHiddenSystem) return a.isHiddenSystem ? 1 : -1;
                    int cmp = a.label.compareToIgnoreCase(b.label);
                    return cmp != 0 ? cmp : a.packageName.compareTo(b.packageName);
                }
            });
        }

        visibleApps.clear();
        for (AppItem item : allApps) {
            boolean selected = active.contains(item.packageName);
            if (item.isHiddenSystem && !showSystemApps && !selected && q.isEmpty()) {
                continue;
            }
            if (!q.isEmpty()) {
                if (!item.labelLower.contains(q) && !item.packageLower.contains(q)) {
                    continue;
                }
            }
            visibleApps.add(item);
        }

        updateSummaryLine();
        if (visibleApps.isEmpty()) {
            if (tvEmptyOrLoading != null) {
                tvEmptyOrLoading.setText(q.isEmpty() ? "Приложения не найдены" : "Ничего не найдено по запросу «" + q + "»");
                tvEmptyOrLoading.setVisibility(View.VISIBLE);
            }
            if (lvApps != null) {
                lvApps.setVisibility(View.GONE);
            }
        } else {
            if (tvEmptyOrLoading != null) {
                tvEmptyOrLoading.setVisibility(View.GONE);
            }
            if (lvApps != null) {
                lvApps.setVisibility(View.VISIBLE);
            }
        }
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
    }

    private void loadIconAsync(final AppItem item, final ImageView target) {
        Drawable cached = iconCache.get(item.packageName);
        if (cached != null) {
            target.setImageDrawable(cached);
            return;
        }
        target.setImageDrawable(null);
        final Context appCtx = activity.getApplicationContext();
        try {
            iconExec.execute(() -> {
                Drawable d = null;
                try {
                    d = item.appInfo.loadIcon(appCtx.getPackageManager());
                } catch (Throwable ignored) {}
                if (d == null) return;
                iconCache.put(item.packageName, d);
                final Drawable loaded = d;
                uiHandler.post(() -> {
                    if (activity.isFinishing() || activity.isDestroyed()) return;
                    if (item.packageName.equals(target.getTag())) {
                        target.setImageDrawable(loaded);
                    }
                });
            });
        } catch (Exception ignored) {}
    }

    void onDestroy() {
        appsExec.shutdownNow();
        iconExec.shutdownNow();
        iconCache.evictAll();
    }

    private final class AppListAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return visibleApps.size();
        }

        @Override
        public Object getItem(int position) {
            return visibleApps.get(position);
        }

        @Override
        public long getItemId(int position) {
            return visibleApps.get(position).packageName.hashCode();
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            RowHolder h;
            if (convertView == null) {
                LinearLayout row = new LinearLayout(activity);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(12), dp(9), dp(10), dp(9));

                ImageView iv = new ImageView(activity);
                int iconPx = dp(36);
                LinearLayout.LayoutParams ivLp = new LinearLayout.LayoutParams(iconPx, iconPx);
                ivLp.rightMargin = dp(10);
                iv.setLayoutParams(ivLp);
                iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
                row.addView(iv);

                LinearLayout textCol = new LinearLayout(activity);
                textCol.setOrientation(LinearLayout.VERTICAL);
                textCol.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                LinearLayout nameRow = new LinearLayout(activity);
                nameRow.setOrientation(LinearLayout.HORIZONTAL);
                nameRow.setGravity(Gravity.CENTER_VERTICAL);

                TextView tvName = new TextView(activity);
                tvName.setTextColor(Color.parseColor("#F8FAFC"));
                tvName.setTextSize(14);
                tvName.setTypeface(Typeface.DEFAULT_BOLD);
                tvName.setSingleLine(true);
                tvName.setEllipsize(TextUtils.TruncateAt.END);
                tvName.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                nameRow.addView(tvName);

                TextView tvBadge = new TextView(activity);
                tvBadge.setText("SYS");
                tvBadge.setTextColor(Color.parseColor("#94A3B8"));
                tvBadge.setTextSize(9);
                tvBadge.setTypeface(Typeface.MONOSPACE);
                tvBadge.setPadding(dp(5), dp(1), dp(5), dp(1));
                tvBadge.setBackground(roundedBg(Color.parseColor("#1E293B"), 4, Color.parseColor("#334155")));
                LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                bLp.leftMargin = dp(6);
                tvBadge.setLayoutParams(bLp);
                nameRow.addView(tvBadge);
                textCol.addView(nameRow);

                TextView tvPkg = new TextView(activity);
                tvPkg.setTextColor(Color.parseColor("#64748B"));
                tvPkg.setTextSize(11);
                tvPkg.setTypeface(Typeface.MONOSPACE);
                tvPkg.setSingleLine(true);
                tvPkg.setEllipsize(TextUtils.TruncateAt.END);
                textCol.addView(tvPkg);

                row.addView(textCol);

                CheckBox cb = new CheckBox(activity);
                cb.setFocusable(false);
                cb.setClickable(false);
                cb.setButtonTintList(ColorStateList.valueOf(Color.parseColor("#2DD4BF")));
                LinearLayout.LayoutParams cbLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                cbLp.leftMargin = dp(8);
                cb.setLayoutParams(cbLp);
                row.addView(cb);

                h = new RowHolder();
                h.icon = iv;
                h.name = tvName;
                h.pkg = tvPkg;
                h.badge = tvBadge;
                h.cb = cb;
                row.setTag(h);

                row.setOnClickListener(v -> {
                    RowHolder rh = (RowHolder) v.getTag();
                    if (rh != null && rh.boundPkg != null) {
                        togglePackage(rh.boundPkg);
                    }
                });
                convertView = row;
            } else {
                h = (RowHolder) convertView.getTag();
            }

            AppItem item = visibleApps.get(position);
            h.boundPkg = item.packageName;
            h.name.setText(item.label);
            h.pkg.setText(item.packageName);
            h.badge.setVisibility(item.isHiddenSystem ? View.VISIBLE : View.GONE);

            boolean checked = activeSet().contains(item.packageName);
            h.cb.setChecked(checked);
            if (AetherConfigStore.APP_FILTER_WHITELIST.equals(currentMode)) {
                h.cb.setButtonTintList(ColorStateList.valueOf(Color.parseColor(checked ? "#38BDF8" : "#64748B")));
                convertView.setBackgroundColor(checked ? Color.parseColor("#0C2340") : Color.TRANSPARENT);
            } else {
                h.cb.setButtonTintList(ColorStateList.valueOf(Color.parseColor(checked ? "#2DD4BF" : "#64748B")));
                convertView.setBackgroundColor(checked ? Color.parseColor("#092A2B") : Color.TRANSPARENT);
            }

            h.icon.setTag(item.packageName);
            loadIconAsync(item, h.icon);
            return convertView;
        }
    }
}
