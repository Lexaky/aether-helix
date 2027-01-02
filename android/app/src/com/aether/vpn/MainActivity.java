package com.aether.vpn;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.StatusBarManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 4201;
    private static final int REQ_NOTIF = 4202;
    private static final String DEFAULT_SNI = "github.com";

    private static final String[] CARRIER_KEYS = {"auto", "mail", "helix", "xhttp"};
    private static final String[] CARRIER_LABELS = {
            "AUTO — Aether-Helix v8.4.0 (Direct Reality + H2Connect, HLXB PQ-FS)",
            "MAIL — БС-Почта (белые списки через черновики IMAP: Яндекс / Rambler / Mail.ru)",
            "HELIX — Direct + H2Connect + MultiPath + cmdDATAGRAM",
            "XHTTP — CDN-совместимый Split-HTTP (packet-up + stream-down)"
    };

    private static final String[] MAIL_PROVIDER_KEYS = {
            AetherConfigStore.MAIL_PROVIDER_YANDEX,
            AetherConfigStore.MAIL_PROVIDER_RAMBLER,
            AetherConfigStore.MAIL_PROVIDER_MAILRU,
            AetherConfigStore.MAIL_PROVIDER_CUSTOM
    };
    private static final String[] MAIL_PROVIDER_LABELS = {
            "Яндекс Почта (imap.yandex.ru:993) — рекомендовано",
            "Rambler Почта (imap.rambler.ru:993)",
            "Mail.ru (imap.mail.ru:993 — нужен Mail Space)",
            "Свой IMAP-сервер (Custom host:port)"
    };

    private static final int[] MAIL_WORKER_VALUES = {0, 1, 2, 3, 4, 5, 6};
    private static final String[] MAIL_WORKER_LABELS = {
            "Авто (3 параллельных потока, оптимально)",
            "1 поток (минимум соединений)",
            "2 потока",
            "3 потока (по умолчанию)",
            "4 потока",
            "5 потоков",
            "6 потоков (максимум)"
    };

    private static final String[] STEALTH_KEYS = {
            AetherConfigStore.STEALTH_BALANCED,
            AetherConfigStore.STEALTH_DAITA_MAX
    };
    private static final String[] STEALTH_LABELS = {
            "Balanced — ~11% BWO, 0 мс задержка, B2 уменьш. ACK (рекомендовано)",
            "DAITA-Max (эксперимент/устар., +188% трафика без доказанной защиты от ML)"
    };

    private static final String[] DESYNC_KEYS = {
            AetherConfigStore.DESYNC_AUTO,
            AetherConfigStore.DESYNC_TCP_OOB,
            AetherConfigStore.DESYNC_TLSREC_SOFT,
            AetherConfigStore.DESYNC_TLSREC
    };
    private static final String[] DESYNC_LABELS = {
            "Auto — чистый старт + авто-OOB при DROP и torst при RST (рекомендовано)",
            "TCP OOB — сплит внутри SNI + 1B TCP URG (обход мобильного ТСПУ)",
            "Soft Fragment — мягкая 3-4 фрагментация ClientHello",
            "TLSRec — 2-record сплит внутри SNI"
    };

    private TextView tvStatusBadge, tvCarrierBadge, tvStats, tvNoticeBanner, tvProbeResult, tvLogs;
    private Button btnConnect, btnProbe, btnMailProbe, btnQuickTile, btnBattery, btnKillSwitch;
    private Button btnTabVpn, btnTabApps;
    private View tabVpnView, tabAppsView;
    private boolean showingAppsTab = false;
    private AppFilterTabController appFilterTab;
    private EditText etUri, etHost, etTcpPort, etQuicPort, etRtcPort, etPsk, etSni, etQuicSni, etVideoPpf;
    private EditText etServerStaticPub, etCertPin;
    private EditText etMailUser, etMailPass, etMailImapAddr, etMailFolder, etMailChannel;
    private LinearLayout mailSection;
    private Spinner spCarrier, spStealthProfile, spDesyncMode, spMailProvider, spMailWorkers;
    private Switch swSplitTunnel, swUdpRelay;

    // XV-CO-03: Retain full base JSONObject across URI import & save so non-UI fields
    // (exit_static_pub, exit_psk, outer_pq, xhttp_down_host, xhttp_dial_ip, udp_fast_path,
    // udp_sidecar_port, udp_bulk_mbps, etc.) are never silently stripped.
    private JSONObject savedBaseConfig = new JSONObject();
    private boolean donorAutoFlag = false;
    private boolean savedMultiUserAuth = false;
    private String savedShortId = "";
    private String savedXhttpPath = "";
    private JSONArray savedAltSnis = null;
    private JSONArray savedDirectDomains = null;
    private JSONArray savedProxyDomains = null;
    private JSONArray savedEndpoints = null;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    // CODE-P2-10 & CODE-P3-04b: Dedicated background executors for Keystore/disk I/O and bounded status polling.
    private final ExecutorService storeExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-ui-store");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService pollExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-ui-poll");
        t.setDaemon(true);
        return t;
    });
    private final AtomicBoolean pollInFlight = new AtomicBoolean(false);
    private boolean pendingConnectAfterVpn = false;
    private boolean configLoaded = false;
    // R2-CO-04: Serialize cold-start Keystore loadSavedConfig() strictly before external URI import.
    private String pendingExternalImportUri = null;
    private boolean currentlyRunning = false;
    private boolean currentlyConnecting = false;
    private volatile long connectRequestedMs = 0L;
    private boolean bindRequested = false;
    private boolean coreBound = false;
    // M-15 / Code-F-08: Suppress spinner/switch writes until initial saved config finishes loading
    // AND verify actual value change in onItemSelected so Android's async initial layout pass never
    // overwrites saved stealth_profile or desync_mode back to index 0!
    private boolean suppressStealthSave = true;
    private boolean suppressDesyncSave = true;
    private boolean suppressSplitSave = true;
    private boolean suppressUdpSave = true;
    private String lastSavedStealth = AetherConfigStore.STEALTH_BALANCED;
    private String lastSavedDesync = AetherConfigStore.DESYNC_AUTO;

    // Binds to persistent :vpn process so libaether_core.so ALWAYS runs EXCLUSIVELY inside :vpn!
    private final ServiceConnection coreConn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            coreBound = true;
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            coreBound = false;
        }
    };

    private final Runnable pollTask = new Runnable() {
        @Override
        public void run() {
            pollStatus();
            uiHandler.postDelayed(this, 2000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // M-25 / F-18: Prevent screenshots / recents thumbnails from capturing PSK & keys.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            }
        }
        buildUi();
        loadSavedConfig();
        if (appFilterTab != null) {
            appFilterTab.loadSavedPrefsAsync();
        }
        // AUD-28: Cronet HttpEngine is initialized exclusively inside :vpn AetherVpnService, never in UI!
        handleIncomingIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        // CL-01: Exported MainActivity MUST NEVER auto-connect on external Intent extras
        // (Quick Tile auto-connect now goes through non-exported TileConnectActivity).
        String action = intent.getAction();
        String incoming = null;
        if (Intent.ACTION_VIEW.equals(action) && intent.getData() != null) {
            incoming = VpnLifecycleController.extractAetherUri(intent.getDataString());
        } else if (Intent.ACTION_SEND.equals(action)) {
            incoming = VpnLifecycleController.extractAetherUri(intent.getStringExtra(Intent.EXTRA_TEXT));
        }
        if (incoming != null && !incoming.isEmpty()) {
            final String extracted = incoming;
            intent.setAction(null);
            intent.setData(null);
            if (!configLoaded) {
                // R2-CO-04: Queue until loadSavedConfig() finishes so Keystore decrypt never races
                // or overwrites imported fields/cleared IMAP credentials.
                pendingExternalImportUri = extracted;
            } else {
                uiHandler.post(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    // CL-01: Always require explicit user confirmation dialog before applying external imports!
                    onImportUri(extracted, true);
                });
            }
        }
    }

    private void dispatchPendingExternalImportIfAny() {
        String pending = pendingExternalImportUri;
        if (pending != null && !pending.isEmpty()) {
            pendingExternalImportUri = null;
            if (!isFinishing() && !isDestroyed()) {
                onImportUri(pending, true);
            }
        }
    }

    private void bindVpnCoreService() {
        if (bindRequested) return;
        try {
            Intent bindIt = new Intent(this, AetherVpnService.class);
            bindIt.setAction(AetherVpnService.ACTION_BIND_CORE);
            // CODE-P2-10: Track bindRequested synchronously so onStop() always unbinds even before onServiceConnected().
            if (bindService(bindIt, coreConn, BIND_AUTO_CREATE)) {
                bindRequested = true;
            }
        } catch (Exception ignored) {}
    }

    @Override
    protected void onStart() {
        super.onStart();
        bindVpnCoreService();
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (bindRequested || coreBound) {
            try { unbindService(coreConn); } catch (Exception ignored) {}
            bindRequested = false;
            coreBound = false;
        }
    }

    @Override
    protected void onDestroy() {
        uiHandler.removeCallbacksAndMessages(null);
        if (appFilterTab != null) {
            appFilterTab.onDestroy();
        }
        storeExec.shutdownNow();
        pollExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshBatteryButtonState();
        uiHandler.post(pollTask);
    }

    @Override
    protected void onPause() {
        super.onPause();
        uiHandler.removeCallbacks(pollTask);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable cardBg(int color, int radiusDp, int strokeColor) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) d.setStroke(dp(1), strokeColor);
        return d;
    }

    private void selectTab(boolean showApps) {
        showingAppsTab = showApps;
        if (tabVpnView != null) {
            tabVpnView.setVisibility(showApps ? View.GONE : View.VISIBLE);
        }
        if (tabAppsView != null) {
            tabAppsView.setVisibility(showApps ? View.VISIBLE : View.GONE);
        }
        if (btnTabVpn != null && btnTabApps != null) {
            if (showApps) {
                btnTabVpn.setBackground(cardBg(Color.TRANSPARENT, 9, 0));
                btnTabVpn.setTextColor(Color.parseColor("#94A3B8"));
                btnTabApps.setBackground(cardBg(Color.parseColor("#0D9488"), 9, Color.parseColor("#14B8A6")));
                btnTabApps.setTextColor(Color.parseColor("#FFFFFF"));
            } else {
                btnTabVpn.setBackground(cardBg(Color.parseColor("#0D9488"), 9, Color.parseColor("#14B8A6")));
                btnTabVpn.setTextColor(Color.parseColor("#FFFFFF"));
                btnTabApps.setBackground(cardBg(Color.TRANSPARENT, 9, 0));
                btnTabApps.setTextColor(Color.parseColor("#94A3B8"));
            }
        }
        if (showApps && appFilterTab != null) {
            appFilterTab.onTabOpened();
        }
    }

    private void updateAppsTabBadge(String mode, int selectedCount) {
        if (btnTabApps == null) return;
        if (AetherConfigStore.APP_FILTER_WHITELIST.equals(mode)) {
            btnTabApps.setText("Приложения (WL: " + selectedCount + ")");
        } else if (selectedCount > 0) {
            btnTabApps.setText("Приложения (BL: " + selectedCount + ")");
        } else {
            btnTabApps.setText("Приложения");
        }
    }

    private void reconnectForAppFilter() {
        if (currentlyRunning || currentlyConnecting) {
            saveConfigAsync(() -> {
                if (isFinishing() || isDestroyed()) return;
                Intent perm = VpnService.prepare(this);
                if (perm != null) {
                    pendingConnectAfterVpn = true;
                    startActivityForResult(perm, REQ_VPN);
                } else {
                    if (appFilterTab != null) {
                        appFilterTab.markReconnectApplied();
                    }
                    selectTab(false);
                    launchVpnService();
                    Toast.makeText(this, "Применяем новый фильтр приложений...", Toast.LENGTH_SHORT).show();
                }
            }, () -> Toast.makeText(this, "Не удалось сохранить конфигурацию в Keystore", Toast.LENGTH_LONG).show());
        }
    }

    private void buildUi() {
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        shell.setBackgroundColor(Color.parseColor("#0B1120"));

        // Fixed top header + 2-tab segmented navigation (VPN | Приложения)
        LinearLayout headerWrap = new LinearLayout(this);
        headerWrap.setOrientation(LinearLayout.VERTICAL);
        headerWrap.setPadding(dp(16), dp(16), dp(16), dp(8));

        TextView title = new TextView(this);
        title.setText("Aether-Helix v8.4.0");
        title.setTextColor(Color.parseColor("#F8FAFC"));
        title.setTextSize(21);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        headerWrap.addView(title);

        TextView sub = new TextView(this);
        sub.setText("gVisor User-Space TUN • HLX9/NoMPTCP • Chrome 133+ • Keystore • Unix IPC");
        sub.setTextColor(Color.parseColor("#94A3B8"));
        sub.setTextSize(11);
        sub.setPadding(0, dp(2), 0, dp(10));
        headerWrap.addView(sub);

        LinearLayout tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setBackground(cardBg(Color.parseColor("#111827"), 12, Color.parseColor("#1F2937")));
        tabBar.setPadding(dp(4), dp(4), dp(4), dp(4));

        btnTabVpn = makeButton("VPN", "#0D9488", "#FFFFFF");
        btnTabVpn.setPadding(dp(10), dp(9), dp(10), dp(9));
        btnTabVpn.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        btnTabVpn.setOnClickListener(v -> selectTab(false));

        btnTabApps = makeButton("Приложения", "#111827", "#94A3B8");
        btnTabApps.setPadding(dp(10), dp(9), dp(10), dp(9));
        btnTabApps.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.15f));
        btnTabApps.setOnClickListener(v -> selectTab(true));

        tabBar.addView(btnTabVpn);
        tabBar.addView(btnTabApps);
        headerWrap.addView(tabBar);
        shell.addView(headerWrap);

        FrameLayout contentFrame = new FrameLayout(this);
        contentFrame.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        shell.addView(contentFrame);

        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Color.parseColor("#0B1120"));
        sv.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(6), dp(16), dp(28));
        sv.addView(root);

        // Status Card
        LinearLayout statusCard = makeCard();
        LinearLayout badgeRow = new LinearLayout(this);
        badgeRow.setOrientation(LinearLayout.HORIZONTAL);
        badgeRow.setGravity(Gravity.CENTER_VERTICAL);

        tvStatusBadge = new TextView(this);
        tvStatusBadge.setText("ОТКЛЮЧЕНО");
        tvStatusBadge.setTextColor(Color.parseColor("#FCA5A5"));
        tvStatusBadge.setTextSize(13);
        tvStatusBadge.setTypeface(Typeface.DEFAULT_BOLD);
        tvStatusBadge.setPadding(dp(10), dp(5), dp(10), dp(5));
        tvStatusBadge.setBackground(cardBg(Color.parseColor("#450A0A"), 8, Color.parseColor("#991B1B")));
        badgeRow.addView(tvStatusBadge);

        tvCarrierBadge = new TextView(this);
        tvCarrierBadge.setText("CARRIER: —");
        tvCarrierBadge.setTextColor(Color.parseColor("#7DD3FC"));
        tvCarrierBadge.setTextSize(12);
        tvCarrierBadge.setTypeface(Typeface.MONOSPACE);
        tvCarrierBadge.setPadding(dp(10), dp(5), dp(10), dp(5));
        LinearLayout.LayoutParams cbLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cbLp.leftMargin = dp(8);
        tvCarrierBadge.setLayoutParams(cbLp);
        tvCarrierBadge.setBackground(cardBg(Color.parseColor("#082F49"), 8, Color.parseColor("#0369A1")));
        badgeRow.addView(tvCarrierBadge);
        statusCard.addView(badgeRow);

        tvStats = new TextView(this);
        tvStats.setText("TX: 0 KB  |  RX: 0 KB  |  Conns: 0  |  TUN: OFF");
        tvStats.setTextColor(Color.parseColor("#CBD5E1"));
        tvStats.setTextSize(12);
        tvStats.setTypeface(Typeface.MONOSPACE);
        tvStats.setPadding(0, dp(10), 0, dp(12));
        statusCard.addView(tvStats);

        // §7.1 plain-language diagnostic reason & §6.4 notice-only signed update banner
        tvNoticeBanner = new TextView(this);
        tvNoticeBanner.setTextColor(Color.parseColor("#FDE68A"));
        tvNoticeBanner.setTextSize(12);
        tvNoticeBanner.setPadding(dp(10), dp(8), dp(10), dp(8));
        tvNoticeBanner.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#475569")));
        LinearLayout.LayoutParams nbLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        nbLp.bottomMargin = dp(10);
        tvNoticeBanner.setLayoutParams(nbLp);
        tvNoticeBanner.setVisibility(View.GONE);
        statusCard.addView(tvNoticeBanner);

        btnConnect = makeButton("ПОДКЛЮЧИТЬ VPN", "#0D9488", "#FFFFFF");
        btnConnect.setOnClickListener(v -> onToggleConnect());
        statusCard.addView(btnConnect);

        // Quick Settings Tile + Background Battery Unrestriction + Always-On Kill Switch (§7.3)
        LinearLayout quickRow = new LinearLayout(this);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        btnQuickTile = makeButton("Плитка", "#1E293B", "#E2E8F0");
        btnBattery = makeButton("Фон: Батарея", "#1E293B", "#FCD34D");
        btnKillSwitch = makeButton("Kill Switch", "#1E293B", "#7DD3FC");
        LinearLayout.LayoutParams qLp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        qLp1.topMargin = dp(8);
        qLp1.rightMargin = dp(4);
        btnQuickTile.setLayoutParams(qLp1);
        LinearLayout.LayoutParams qLp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.25f);
        qLp2.topMargin = dp(8);
        qLp2.leftMargin = dp(4);
        qLp2.rightMargin = dp(4);
        btnBattery.setLayoutParams(qLp2);
        LinearLayout.LayoutParams qLp3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        qLp3.topMargin = dp(8);
        qLp3.leftMargin = dp(4);
        btnKillSwitch.setLayoutParams(qLp3);
        btnQuickTile.setOnClickListener(v -> onAddQuickTile());
        btnBattery.setOnClickListener(v -> onRequestIgnoreBattery());
        btnKillSwitch.setOnClickListener(v -> onOpenVpnKillSwitchSettings());
        quickRow.addView(btnQuickTile);
        quickRow.addView(btnBattery);
        quickRow.addView(btnKillSwitch);
        statusCard.addView(quickRow);
        root.addView(statusCard);

        // URI Import/Export Card (§7.5 QR deep-link & scanner support; CL-07 masked input)
        LinearLayout uriCard = makeCard();
        uriCard.addView(makeSectionLabel("Быстрый импорт / QR / экспорт aether://"));
        etUri = makeInput("Вставьте aether://... URI с сервера или отсканируйте QR", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        uriCard.addView(etUri);

        LinearLayout uriBtns = new LinearLayout(this);
        uriBtns.setOrientation(LinearLayout.HORIZONTAL);
        Button btnImport = makeButton("Импорт URI", "#1E40AF", "#FFFFFF");
        Button btnQr = makeButton("QR-код", "#0F766E", "#FFFFFF");
        Button btnCopy = makeButton("Копировать", "#334155", "#E2E8F0");
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.15f);
        half.topMargin = dp(8);
        half.rightMargin = dp(4);
        btnImport.setLayoutParams(half);
        LinearLayout.LayoutParams halfQr = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f);
        halfQr.topMargin = dp(8);
        halfQr.leftMargin = dp(4);
        halfQr.rightMargin = dp(4);
        btnQr.setLayoutParams(halfQr);
        LinearLayout.LayoutParams half2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        half2.topMargin = dp(8);
        half2.leftMargin = dp(4);
        btnCopy.setLayoutParams(half2);
        btnImport.setOnClickListener(v -> onImportUri());
        btnQr.setOnClickListener(v -> onScanQrCode());
        btnCopy.setOnClickListener(v -> onCopyUri());
        uriBtns.addView(btnImport);
        uriBtns.addView(btnQr);
        uriBtns.addView(btnCopy);
        uriCard.addView(uriBtns);
        root.addView(uriCard);

        // Settings Card
        LinearLayout cfgCard = makeCard();
        cfgCard.addView(makeSectionLabel("Настройки сервера и скрытности"));

        cfgCard.addView(makeFieldLabel("Транспортный режим (Carrier)"));
        spCarrier = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, CARRIER_LABELS);
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spCarrier.setAdapter(ad);
        spCarrier.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        spCarrier.setPadding(dp(8), dp(8), dp(8), dp(8));
        spCarrier.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                updateMailSectionVisibility();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        cfgCard.addView(spCarrier);

        // Whitelist Mail Drafts (IMAP) configuration panel — shown automatically when carrier=mail.
        mailSection = new LinearLayout(this);
        mailSection.setOrientation(LinearLayout.VERTICAL);
        mailSection.setBackground(cardBg(Color.parseColor("#0F172A"), 10, Color.parseColor("#0E7490")));
        mailSection.setPadding(dp(12), dp(12), dp(12), dp(12));
        LinearLayout.LayoutParams msLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        msLp.topMargin = dp(10);
        msLp.bottomMargin = dp(4);
        mailSection.setLayoutParams(msLp);
        mailSection.setVisibility(View.GONE);

        TextView mailTitle = new TextView(this);
        mailTitle.setText("БС-Почта (трафик через черновики IMAP)");
        mailTitle.setTextColor(Color.parseColor("#38BDF8"));
        mailTitle.setTextSize(13);
        mailTitle.setTypeface(Typeface.DEFAULT_BOLD);
        mailSection.addView(mailTitle);

        TextView mailHint = new TextView(this);
        mailHint.setText("Для белых списков: трафик шифруется E2E (HLX9) и идёт через черновики. Для Яндекса нужен пароль приложения: Яндекс ID → Безопасность → Пароли приложений → Почта (шифруется Android Keystore).");
        mailHint.setTextColor(Color.parseColor("#94A3B8"));
        mailHint.setTextSize(11);
        mailHint.setPadding(0, dp(3), 0, dp(6));
        mailSection.addView(mailHint);

        mailSection.addView(makeFieldLabel("Почтовый провайдер"));
        spMailProvider = new Spinner(this);
        ArrayAdapter<String> mpAd = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, MAIL_PROVIDER_LABELS);
        mpAd.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spMailProvider.setAdapter(mpAd);
        spMailProvider.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        spMailProvider.setPadding(dp(8), dp(8), dp(8), dp(8));
        spMailProvider.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                updateMailImapHint();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        mailSection.addView(spMailProvider);

        mailSection.addView(makeFieldLabel("Email (логин ящика)"));
        etMailUser = makeInput("name@ya.ru или name@rambler.ru", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        mailSection.addView(etMailUser);

        mailSection.addView(makeFieldLabel("Пароль приложения IMAP (Keystore AES-GCM)"));
        etMailPass = makeInput("16-символьный пароль приложения Почты", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        mailSection.addView(etMailPass);

        mailSection.addView(makeFieldLabel("IMAP сервер host:port (пусто = авто по провайдеру)"));
        etMailImapAddr = makeInput("imap.yandex.ru:993", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        mailSection.addView(etMailImapAddr);

        LinearLayout mailMetaRow = new LinearLayout(this);
        mailMetaRow.setOrientation(LinearLayout.HORIZONTAL);
        etMailFolder = makeTextCol(mailMetaRow, "Папка (auto = C2S/S2C)", "auto");
        etMailChannel = makeTextCol(mailMetaRow, "Канал (namespace)", "default");
        mailSection.addView(mailMetaRow);

        mailSection.addView(makeFieldLabel("Параллельные потоки отправки (TX lanes)"));
        spMailWorkers = new Spinner(this);
        ArrayAdapter<String> mwAd = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, MAIL_WORKER_LABELS);
        mwAd.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spMailWorkers.setAdapter(mwAd);
        spMailWorkers.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        spMailWorkers.setPadding(dp(8), dp(8), dp(8), dp(8));
        mailSection.addView(spMailWorkers);

        btnMailProbe = makeButton("ПРОВЕРИТЬ ПОЧТУ (IMAP Probe)", "#0369A1", "#FFFFFF");
        LinearLayout.LayoutParams mpBtnLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        mpBtnLp.topMargin = dp(10);
        btnMailProbe.setLayoutParams(mpBtnLp);
        btnMailProbe.setOnClickListener(v -> onRunMailProbe());
        mailSection.addView(btnMailProbe);

        cfgCard.addView(mailSection);

        cfgCard.addView(makeFieldLabel("Профиль анти-ML скрытности (Stealth Profile)"));
        spStealthProfile = new Spinner(this);
        ArrayAdapter<String> stealthAd = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, STEALTH_LABELS);
        stealthAd.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spStealthProfile.setAdapter(stealthAd);
        spStealthProfile.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        spStealthProfile.setPadding(dp(8), dp(8), dp(8), dp(8));
        spStealthProfile.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                if (suppressStealthSave) return;
                final String profile = STEALTH_KEYS[pos >= 0 && pos < STEALTH_KEYS.length ? pos : 0];
                if (profile.equals(lastSavedStealth)) return;
                lastSavedStealth = profile;
                final android.content.Context appCtx = getApplicationContext();
                storeExec.execute(() -> AetherConfigStore.setStealthProfile(appCtx, profile));
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        cfgCard.addView(spStealthProfile);

        cfgCard.addView(makeFieldLabel("Фрагментация ClientHello (Desync / Fast torst)"));
        spDesyncMode = new Spinner(this);
        ArrayAdapter<String> desyncAd = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, DESYNC_LABELS);
        desyncAd.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spDesyncMode.setAdapter(desyncAd);
        spDesyncMode.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        spDesyncMode.setPadding(dp(8), dp(8), dp(8), dp(8));
        spDesyncMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                if (suppressDesyncSave) return;
                final String mode = DESYNC_KEYS[pos >= 0 && pos < DESYNC_KEYS.length ? pos : 0];
                if (mode.equals(lastSavedDesync)) return;
                lastSavedDesync = mode;
                final android.content.Context appCtx = getApplicationContext();
                storeExec.execute(() -> AetherConfigStore.setDesyncMode(appCtx, mode));
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        cfgCard.addView(spDesyncMode);

        swSplitTunnel = new Switch(this);
        swSplitTunnel.setText("Split Tunneling (РФ / банки / LAN напрямую)");
        swSplitTunnel.setTextColor(Color.parseColor("#E2E8F0"));
        swSplitTunnel.setTextSize(13);
        swSplitTunnel.setChecked(AetherConfigStore.DEFAULT_SPLIT_TUNNEL);
        swSplitTunnel.setPadding(dp(4), dp(12), dp(4), dp(6));
        swSplitTunnel.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressSplitSave) return;
            if (isChecked && savedBaseConfig != null && savedBaseConfig.optBoolean("strict_mode", false)) {
                setSplitSwitch(false);
                return;
            }
            if (appFilterTab != null) {
                boolean strict = savedBaseConfig != null && savedBaseConfig.optBoolean("strict_mode", false);
                appFilterTab.updatePolicyContext(strict, isChecked);
            }
            final android.content.Context appCtx = getApplicationContext();
            storeExec.execute(() -> AetherConfigStore.setSplitTunnelEnabled(appCtx, isChecked));
        });
        cfgCard.addView(swSplitTunnel);

        swUdpRelay = new Switch(this);
        swUdpRelay.setText("UDP-over-Helix (игры, Discord, WebRTC, звонки; QUIC 443 → TCP)");
        swUdpRelay.setTextColor(Color.parseColor("#E2E8F0"));
        swUdpRelay.setTextSize(13);
        swUdpRelay.setChecked(AetherConfigStore.DEFAULT_UDP_RELAY);
        swUdpRelay.setPadding(dp(4), dp(6), dp(4), dp(6));
        swUdpRelay.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressUdpSave) return;
            final android.content.Context appCtx = getApplicationContext();
            storeExec.execute(() -> AetherConfigStore.setUdpRelayEnabled(appCtx, isChecked));
        });
        cfgCard.addView(swUdpRelay);

        cfgCard.addView(makeFieldLabel("Сервер (IP или домен)"));
        etHost = makeInput("vpn.example.com или IP сервера", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        cfgCard.addView(etHost);

        LinearLayout portRow = new LinearLayout(this);
        portRow.setOrientation(LinearLayout.HORIZONTAL);
        etTcpPort = makePortCol(portRow, "TCP/HTTPS", "443");
        etQuicPort = makePortCol(portRow, "QUIC UDP", "443");
        etRtcPort = makePortCol(portRow, "RTC UDP", "8444");
        cfgCard.addView(portRow);

        cfgCard.addView(makeFieldLabel("Pre-Shared Key (PSK, шифруется Android Keystore)"));
        etPsk = makeInput("Ключ из вывода aether-server", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        cfgCard.addView(etPsk);

        cfgCard.addView(makeFieldLabel("Server Static PubKey (spub, опционально)"));
        etServerStaticPub = makeInput("base64url 32B pubkey из aether://", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        cfgCard.addView(etServerStaticPub);

        cfgCard.addView(makeFieldLabel("Reality Cert Pin (SHA-256, опционально)"));
        etCertPin = makeInput("SHA-256 hex/base64url certpin", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        cfgCard.addView(etCertPin);

        cfgCard.addView(makeFieldLabel("Внешний Cover SNI (Chrome 133+ ALPS 17613)"));
        etSni = makeInput(DEFAULT_SNI, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        cfgCard.addView(etSni);

        cfgCard.addView(makeFieldLabel("Внутренний QUIC SNI (скрыт через QUICstep)"));
        etQuicSni = makeInput(DEFAULT_SNI, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        cfgCard.addView(etQuicSni);

        cfgCard.addView(makeFieldLabel("Obscura-RTP пакетов на видеокадр (5 ≈ 135 KB/s)"));
        etVideoPpf = makeInput("5", InputType.TYPE_CLASS_NUMBER);
        cfgCard.addView(etVideoPpf);

        btnProbe = makeButton("SELF-PROBE (проверить ТСПУ и носители)", "#4338CA", "#FFFFFF");
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pbLp.topMargin = dp(12);
        btnProbe.setLayoutParams(pbLp);
        btnProbe.setOnClickListener(v -> onRunProbe());
        cfgCard.addView(btnProbe);

        tvProbeResult = new TextView(this);
        tvProbeResult.setTextColor(Color.parseColor("#A5F3FC"));
        tvProbeResult.setTextSize(12);
        tvProbeResult.setTypeface(Typeface.MONOSPACE);
        tvProbeResult.setPadding(0, dp(8), 0, 0);
        tvProbeResult.setVisibility(View.GONE);
        cfgCard.addView(tvProbeResult);
        root.addView(cfgCard);

        // Logs Card
        LinearLayout logCard = makeCard();
        logCard.addView(makeSectionLabel("Живые логи ядра Aether"));
        tvLogs = new TextView(this);
        tvLogs.setText("Ожидание запуска...");
        tvLogs.setTextColor(Color.parseColor("#94A3B8"));
        tvLogs.setTextSize(11);
        tvLogs.setTypeface(Typeface.MONOSPACE);
        tvLogs.setBackgroundColor(Color.parseColor("#020617"));
        tvLogs.setPadding(dp(10), dp(10), dp(10), dp(10));
        logCard.addView(tvLogs);
        root.addView(logCard);

        tabVpnView = sv;
        contentFrame.addView(tabVpnView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        appFilterTab = new AppFilterTabController(this, uiHandler, storeExec, new AppFilterTabController.HostCallbacks() {
            @Override
            public void onAppFilterSummaryChanged(String mode, int selectedCount) {
                updateAppsTabBadge(mode, selectedCount);
            }

            @Override
            public void onRequestReconnectToApplyAppFilter() {
                reconnectForAppFilter();
            }
        });
        tabAppsView = appFilterTab.buildView();
        contentFrame.addView(tabAppsView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        selectTab(false);
        setContentView(shell);
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(cardBg(Color.parseColor("#111827"), 14, Color.parseColor("#1F2937")));
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeSectionLabel(String txt) {
        TextView tv = new TextView(this);
        tv.setText(txt);
        tv.setTextColor(Color.parseColor("#E2E8F0"));
        tv.setTextSize(14);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(0, 0, 0, dp(8));
        return tv;
    }

    private TextView makeFieldLabel(String txt) {
        TextView tv = new TextView(this);
        tv.setText(txt);
        tv.setTextColor(Color.parseColor("#94A3B8"));
        tv.setTextSize(12);
        tv.setPadding(0, dp(8), 0, dp(4));
        return tv;
    }

    private EditText makeInput(String hint, int inputType) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(Color.parseColor("#475569"));
        et.setTextColor(Color.parseColor("#F8FAFC"));
        et.setTextSize(14);
        et.setInputType(inputType);
        et.setSingleLine(true);
        et.setBackground(cardBg(Color.parseColor("#1E293B"), 8, Color.parseColor("#334155")));
        et.setPadding(dp(10), dp(9), dp(10), dp(9));
        return et;
    }

    private EditText makePortCol(LinearLayout row, String label, String defVal) {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.rightMargin = dp(6);
        col.setLayoutParams(lp);
        col.addView(makeFieldLabel(label));
        EditText et = makeInput(defVal, InputType.TYPE_CLASS_NUMBER);
        et.setText(defVal);
        col.addView(et);
        row.addView(col);
        return et;
    }

    private EditText makeTextCol(LinearLayout row, String label, String defVal) {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.rightMargin = dp(6);
        col.setLayoutParams(lp);
        col.addView(makeFieldLabel(label));
        EditText et = makeInput(defVal, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        et.setText(defVal);
        col.addView(et);
        row.addView(col);
        return et;
    }

    private String selectedCarrier() {
        int pos = spCarrier != null ? spCarrier.getSelectedItemPosition() : 0;
        return CARRIER_KEYS[pos >= 0 && pos < CARRIER_KEYS.length ? pos : 0];
    }

    private String selectedMailProvider() {
        int pos = spMailProvider != null ? spMailProvider.getSelectedItemPosition() : 0;
        return MAIL_PROVIDER_KEYS[pos >= 0 && pos < MAIL_PROVIDER_KEYS.length ? pos : 0];
    }

    private int selectedMailWorkers() {
        int pos = spMailWorkers != null ? spMailWorkers.getSelectedItemPosition() : 0;
        return MAIL_WORKER_VALUES[pos >= 0 && pos < MAIL_WORKER_VALUES.length ? pos : 0];
    }

    private void updateMailSectionVisibility() {
        if (mailSection == null) return;
        boolean isMail = AetherConfigStore.CARRIER_MAIL.equals(selectedCarrier());
        mailSection.setVisibility(isMail ? View.VISIBLE : View.GONE);
        if (btnProbe != null) {
            btnProbe.setText(isMail
                    ? "ПРОВЕРИТЬ ПОЧТУ (IMAP Probe)"
                    : "SELF-PROBE (проверить ТСПУ и носители)");
        }
    }

    private void updateMailImapHint() {
        if (etMailImapAddr == null) return;
        String def = AetherConfigStore.defaultMailImapAddr(selectedMailProvider());
        String cur = etMailImapAddr.getText().toString().trim();
        // If the current IMAP address matches another provider's default preset, sync it cleanly.
        if (!cur.isEmpty() && !cur.equalsIgnoreCase(def)) {
            for (String p : MAIL_PROVIDER_KEYS) {
                String pDef = AetherConfigStore.defaultMailImapAddr(p);
                if (!pDef.isEmpty() && cur.equalsIgnoreCase(pDef)) {
                    etMailImapAddr.setText(def);
                    break;
                }
            }
        }
        etMailImapAddr.setHint(def.isEmpty() ? "imap.example.com:993 (обязательно)" : def + " (по умолчанию)");
    }

    private Button makeButton(String text, String bgHex, String fgHex) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(Color.parseColor(fgHex));
        b.setTextSize(13);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setBackground(cardBg(Color.parseColor(bgHex), 10, 0));
        b.setPadding(dp(12), dp(12), dp(12), dp(12));
        return b;
    }

    private int parseIntOr(EditText et, int def) {
        try {
            return Integer.parseInt(et.getText().toString().trim());
        } catch (Exception e) {
            return def;
        }
    }

    private String selectedStealthProfile() {
        int pos = spStealthProfile != null ? spStealthProfile.getSelectedItemPosition() : 0;
        return STEALTH_KEYS[pos >= 0 && pos < STEALTH_KEYS.length ? pos : 0];
    }

    private String selectedDesyncMode() {
        int pos = spDesyncMode != null ? spDesyncMode.getSelectedItemPosition() : 0;
        return DESYNC_KEYS[pos >= 0 && pos < DESYNC_KEYS.length ? pos : 0];
    }

    private JSONObject buildConfigJson() throws Exception {
        // XV-CO-03: Clone the retained base JSONObject first so non-UI fields (exit_static_pub,
        // exit_psk, outer_pq, xhttp_down_host, xhttp_dial_ip, udp_fast_path, udp_sidecar_port,
        // udp_bulk_mbps, strict_mode, etc.) are preserved intact across URI import & save.
        JSONObject o = (savedBaseConfig != null && savedBaseConfig.length() > 0)
                ? new JSONObject(savedBaseConfig.toString())
                : new JSONObject();
        if (!o.has("name") || o.optString("name", "").trim().isEmpty()) {
            o.put("name", "Aether Android");
        }
        o.put("host", etHost.getText().toString().trim());
        o.put("tcp_port", parseIntOr(etTcpPort, 443));
        o.put("quic_port", parseIntOr(etQuicPort, 443));
        o.put("rtc_port", parseIntOr(etRtcPort, 8444));
        o.put("psk", etPsk.getText().toString().trim());
        String spub = etServerStaticPub.getText().toString().trim();
        if (!spub.isEmpty()) o.put("server_static_pub", spub); else o.remove("server_static_pub");
        String cpin = etCertPin.getText().toString().trim();
        if (!cpin.isEmpty()) o.put("cert_pin", cpin); else o.remove("cert_pin");
        if (savedShortId != null && !savedShortId.isEmpty()) o.put("short_id", savedShortId);
        if (savedMultiUserAuth) o.put("user_auth", true);
        if (donorAutoFlag) o.put("donor_auto", true);
        if (savedXhttpPath != null && !savedXhttpPath.isEmpty()) o.put("xhttp_path", savedXhttpPath);
        if (savedAltSnis != null && savedAltSnis.length() > 0) o.put("alt_snis", savedAltSnis);
        if (savedDirectDomains != null && savedDirectDomains.length() > 0) {
            o.put("direct_domains", savedDirectDomains);
        } else {
            o.remove("direct_domains");
        }
        if (savedProxyDomains != null && savedProxyDomains.length() > 0) o.put("proxy_domains", savedProxyDomains);
        if (savedEndpoints != null && savedEndpoints.length() > 0) o.put("endpoints", savedEndpoints);
        boolean strictMode = o.optBoolean("strict_mode", false);
        // R2-CO-03: StrictMode always forces split_tunnel=false.
        o.put("split_tunnel", !strictMode && swSplitTunnel != null && swSplitTunnel.isChecked());
        o.put("udp_relay", swUdpRelay == null || swUdpRelay.isChecked());
        String sniVal = etSni.getText().toString().trim();
        String qsniVal = etQuicSni.getText().toString().trim();
        o.put("sni", sniVal.isEmpty() ? DEFAULT_SNI : sniVal);
        o.put("quic_sni", qsniVal.isEmpty() ? (sniVal.isEmpty() ? DEFAULT_SNI : sniVal) : qsniVal);
        String car = selectedCarrier();
        o.put("carrier", car);
        o.put("stealth_profile", selectedStealthProfile());
        String dm = selectedDesyncMode();
        o.put("desync_mode", dm);
        // CL-06: Disable unused local SOCKS5/HTTP TCP proxy listeners on Android TUN.
        o.put("socks_addr", "");
        o.put("http_addr", "");
        o.put("video_ppf", parseIntOr(etVideoPpf, 5));

        // Whitelist Mail Drafts (IMAP) fields — persisted encrypted inside Android Keystore even when switching modes.
        String mProv = selectedMailProvider();
        String mAddr = etMailImapAddr != null ? etMailImapAddr.getText().toString().trim() : "";
        String mUser = etMailUser != null ? etMailUser.getText().toString().trim() : "";
        String mPass = etMailPass != null ? etMailPass.getText().toString().trim() : "";
        String mFolder = etMailFolder != null ? etMailFolder.getText().toString().trim() : "";
        String mChan = etMailChannel != null ? etMailChannel.getText().toString().trim() : "";
        int mWorkers = selectedMailWorkers();
        boolean hasMailFields = AetherConfigStore.CARRIER_MAIL.equals(car) || !mUser.isEmpty() || !mPass.isEmpty() || !mAddr.isEmpty();
        if (hasMailFields) {
            o.put("mail_provider", mProv);
            if (!mAddr.isEmpty()) o.put("mail_imap_addr", mAddr); else o.remove("mail_imap_addr");
            if (!mUser.isEmpty()) o.put("mail_user", mUser); else o.remove("mail_user");
            if (!mPass.isEmpty()) o.put("mail_pass", mPass); else o.remove("mail_pass");
            if (!mFolder.isEmpty()) o.put("mail_folder", mFolder); else o.remove("mail_folder");
            if (!mChan.isEmpty()) o.put("mail_channel", mChan); else o.remove("mail_channel");
            if (mWorkers > 0) o.put("mail_workers", mWorkers); else o.remove("mail_workers");
        } else {
            o.remove("mail_provider");
            o.remove("mail_imap_addr");
            o.remove("mail_user");
            o.remove("mail_pass");
            o.remove("mail_folder");
            o.remove("mail_channel");
            o.remove("mail_workers");
        }
        return o;
    }

    private void saveConfigAsync(Runnable onSuccess, Runnable onFailure) {
        final String serialized;
        try {
            serialized = buildConfigJson().toString();
        } catch (Exception e) {
            if (onFailure != null) onFailure.run();
            return;
        }
        final android.content.Context appCtx = getApplicationContext();
        storeExec.execute(() -> {
            boolean ok = AetherConfigStore.saveConfigJson(appCtx, serialized);
            if (ok) {
                AetherTileService.requestRefresh(appCtx);
                if (onSuccess != null) {
                    uiHandler.post(onSuccess);
                }
            } else {
                if (onFailure != null) {
                    uiHandler.post(onFailure);
                } else {
                    uiHandler.post(() -> Toast.makeText(MainActivity.this, "Ошибка сохранения в Android Keystore", Toast.LENGTH_LONG).show());
                }
            }
        });
    }

    private void saveConfig() {
        saveConfigAsync(null, null);
    }

    private void loadSavedConfig() {
        etHost.setText("");
        etTcpPort.setText("443");
        etQuicPort.setText("443");
        etRtcPort.setText("8444");
        etSni.setText(DEFAULT_SNI);
        etQuicSni.setText(DEFAULT_SNI);
        etVideoPpf.setText("5");
        etMailFolder.setText("auto");
        etMailChannel.setText("default");
        updateMailImapHint();
        updateMailSectionVisibility();
        final android.content.Context appCtx = getApplicationContext();
        storeExec.execute(() -> {
            final String raw = AetherConfigStore.loadConfigJson(appCtx);
            final String fallbackProfile = raw.isEmpty() ? AetherConfigStore.getStealthProfile(appCtx) : AetherConfigStore.STEALTH_BALANCED;
            final boolean fallbackSplit = AetherConfigStore.isSplitTunnelEnabled(appCtx);
            final String fallbackDesync = AetherConfigStore.getDesyncMode(appCtx);
            final boolean fallbackUdp = AetherConfigStore.isUdpRelayEnabled(appCtx);
            uiHandler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                if (raw.isEmpty()) {
                    selectStealthSpinner(fallbackProfile);
                    selectDesyncSpinner(fallbackDesync);
                    setSplitSwitch(fallbackSplit);
                    if (swSplitTunnel != null) swSplitTunnel.setEnabled(true);
                    if (appFilterTab != null) appFilterTab.updatePolicyContext(false, fallbackSplit);
                    setUdpSwitch(fallbackUdp);
                    configLoaded = true;
                    dispatchPendingExternalImportIfAny();
                    return;
                }
                try {
                    applyConfigJson(new JSONObject(raw), fallbackProfile, fallbackSplit, fallbackDesync, fallbackUdp, false);
                } catch (Exception ignored) {
                    selectStealthSpinner(fallbackProfile);
                    selectDesyncSpinner(fallbackDesync);
                    setSplitSwitch(fallbackSplit);
                    if (swSplitTunnel != null) swSplitTunnel.setEnabled(true);
                    if (appFilterTab != null) appFilterTab.updatePolicyContext(false, fallbackSplit);
                    setUdpSwitch(fallbackUdp);
                }
                configLoaded = true;
                dispatchPendingExternalImportIfAny();
            });
        });
    }

    private void setSplitSwitch(boolean enabled) {
        if (swSplitTunnel == null) return;
        suppressSplitSave = true;
        try {
            swSplitTunnel.setChecked(enabled);
        } finally {
            suppressSplitSave = false;
        }
    }

    private void setUdpSwitch(boolean enabled) {
        if (swUdpRelay == null) return;
        suppressUdpSave = true;
        try {
            swUdpRelay.setChecked(enabled);
        } finally {
            suppressUdpSave = false;
        }
    }

    private void selectStealthSpinner(String profile) {
        if (spStealthProfile == null) return;
        String norm = AetherConfigStore.normalizeStealthProfile(profile);
        lastSavedStealth = norm;
        suppressStealthSave = true;
        int idx = 0;
        for (int i = 0; i < STEALTH_KEYS.length; i++) {
            if (STEALTH_KEYS[i].equals(norm)) {
                idx = i;
                break;
            }
        }
        spStealthProfile.setSelection(idx, false);
        spStealthProfile.post(() -> suppressStealthSave = false);
    }

    private void selectDesyncSpinner(String mode) {
        if (spDesyncMode == null) return;
        String norm = AetherConfigStore.normalizeDesyncMode(mode);
        lastSavedDesync = norm;
        suppressDesyncSave = true;
        int idx = 0;
        for (int i = 0; i < DESYNC_KEYS.length; i++) {
            if (DESYNC_KEYS[i].equals(norm)) {
                idx = i;
                break;
            }
        }
        spDesyncMode.setSelection(idx, false);
        spDesyncMode.post(() -> suppressDesyncSave = false);
    }

    /**
     * AUD-23: MainActivity NEVER spawns libaether_core.so directly!
     * It asks :vpn AetherVpnService (via bindService ACTION_BIND_CORE) and waits for the Unix API socket.
     */
    private void ensureVpnCoreReady() throws Exception {
        if (AetherCoreBridge.isApiAlive(this)) return;
        uiHandler.post(this::bindVpnCoreService);
        if (!AetherCoreBridge.waitForApi(this, 4500)) {
            throw new Exception("Сервис :vpn не отвечает по Unix API (перезапустите приложение)");
        }
    }

    private void onAddQuickTile() {
        if (Build.VERSION.SDK_INT >= 33) {
            StatusBarManager sbm = getSystemService(StatusBarManager.class);
            if (sbm != null) {
                sbm.requestAddTileService(
                        new ComponentName(this, AetherTileService.class),
                        "Aether Helix",
                        Icon.createWithResource(this, R.drawable.ic_qs_aether),
                        getMainExecutor(),
                        result -> {
                            if (result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED) {
                                Toast.makeText(this, "Плитка «Aether Helix» добавлена в шторку!", Toast.LENGTH_SHORT).show();
                            } else if (result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) {
                                Toast.makeText(this, "Плитка «Aether Helix» уже есть в шторке", Toast.LENGTH_SHORT).show();
                            } else {
                                Toast.makeText(this, "Откройте шторку → Изменить → перетащите «Aether Helix»", Toast.LENGTH_LONG).show();
                            }
                        }
                );
                return;
            }
        }
        Toast.makeText(this, "Смахните шторку вниз → Изменить (карандаш) → добавьте плитку «Aether Helix»", Toast.LENGTH_LONG).show();
    }

    private void refreshBatteryButtonState() {
        if (btnBattery == null) return;
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        boolean ignoring = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        if (ignoring) {
            btnBattery.setText("Фон: Без ограничений ✓");
            btnBattery.setTextColor(Color.parseColor("#86EFAC"));
            btnBattery.setBackground(cardBg(Color.parseColor("#052E16"), 10, Color.parseColor("#15803D")));
        } else {
            btnBattery.setText("Фон: Снять лимит батареи");
            btnBattery.setTextColor(Color.parseColor("#FCD34D"));
            btnBattery.setBackground(cardBg(Color.parseColor("#451A03"), 10, Color.parseColor("#B45309")));
        }
    }

    private void onOpenVpnKillSwitchSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
            Toast.makeText(
                    this,
                    "Откройте шестерёнку у «Aether Stealth» → включите «Постоянная VPN» и «Блокировать подключения без VPN»",
                    Toast.LENGTH_LONG
            ).show();
        } catch (Exception e) {
            Toast.makeText(this, "Откройте Настройки → Сеть и интернет → VPN → Aether Stealth → Постоянная VPN", Toast.LENGTH_LONG).show();
        }
    }

    private void onScanQrCode() {
        // CL-01: Do NOT invoke implicit "com.google.zxing.client.android.SCAN" intent
        // (hijackable by arbitrary third-party apps). System camera QR scans route directly
        // through our ACTION_VIEW handler into the mandatory confirmation AlertDialog.
        Toast.makeText(
                this,
                "Отсканируйте QR-код встроенной камерой телефона — ссылка aether:// откроется в Aether с окном подтверждения",
                Toast.LENGTH_LONG
        ).show();
    }

    private void onRequestIgnoreBattery() {
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        if (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName())) {
            Toast.makeText(this, "Фоновая работа уже разрешена без ограничений батареи!", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            Intent it = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            it.setData(Uri.parse("package:" + getPackageName()));
            startActivity(it);
        } catch (Exception e) {
            try {
                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (Exception ex) {
                Toast.makeText(this, "Откройте Настройки → Батарея → Aether Stealth → Без ограничений", Toast.LENGTH_LONG).show();
            }
        }
    }

    private static JSONArray filterSafeDirectDomains(JSONArray raw) {
        if (raw == null || raw.length() == 0) {
            return null;
        }
        JSONArray safe = new JSONArray();
        for (int i = 0; i < raw.length(); i++) {
            String entry = raw.optString(i, "").trim();
            if (VpnLifecycleController.isSafeDirectDomainEntry(entry)) {
                safe.put(entry);
            }
        }
        return safe.length() > 0 ? safe : null;
    }

    private void applyConfigJson(JSONObject c, String fallbackStealthProfile, boolean fallbackSplit, String fallbackDesync, boolean fallbackUdp, boolean isUriImport) {
        String prevCarrier = selectedCarrier();
        String prevProvider = selectedMailProvider();
        String prevImapAddr = etMailImapAddr != null ? etMailImapAddr.getText().toString().trim() : "";

        // XV-CO-03: Preserve complete base JSONObject (including non-UI fields such as
        // exit_static_pub, exit_psk, outer_pq, xhttp_down_host, xhttp_dial_ip, udp_fast_path,
        // udp_sidecar_port, udp_bulk_mbps, strict_mode, etc.).
        JSONObject baseCopy;
        try {
            baseCopy = new JSONObject(c.toString());
        } catch (Exception e) {
            baseCopy = new JSONObject();
        }
        baseCopy.remove("socks_addr");
        baseCopy.remove("http_addr");

        JSONArray filteredDirect = filterSafeDirectDomains(c.optJSONArray("direct_domains"));
        if (filteredDirect != null) {
            try { baseCopy.put("direct_domains", filteredDirect); } catch (Exception ignored) {}
        } else {
            baseCopy.remove("direct_domains");
        }

        boolean strictMode = c.optBoolean("strict_mode", false);
        if (strictMode) {
            try { baseCopy.put("split_tunnel", false); } catch (Exception ignored) {}
        }

        String newCarrier = c.optString("carrier", "auto");
        // R2-CO-04: Clear saved IMAP credentials on ANY URI import (both deep-link AND manual/clipboard!)
        // that alters mail_imap_addr or mail_provider or switches carrier to "mail".
        boolean clearMailCreds = isUriImport && VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                prevCarrier,
                prevProvider,
                prevImapAddr,
                newCarrier,
                c.has("mail_provider"),
                c.optString("mail_provider", ""),
                c.has("mail_imap_addr"),
                c.optString("mail_imap_addr", "")
        );
        if (clearMailCreds) {
            baseCopy.remove("mail_user");
            baseCopy.remove("mail_pass");
        }
        savedBaseConfig = baseCopy;

        etHost.setText(c.optString("host", ""));
        etTcpPort.setText(String.valueOf(c.optInt("tcp_port", 443)));
        etQuicPort.setText(String.valueOf(c.optInt("quic_port", 443)));
        etRtcPort.setText(String.valueOf(c.optInt("rtc_port", 8444)));
        etPsk.setText(c.optString("psk", ""));
        etServerStaticPub.setText(c.optString("server_static_pub", ""));
        etCertPin.setText(c.optString("cert_pin", ""));
        savedShortId = c.optString("short_id", "").trim();
        savedMultiUserAuth = c.optBoolean("user_auth", false);
        donorAutoFlag = c.optBoolean("donor_auto", false);
        savedXhttpPath = c.optString("xhttp_path", "").trim();
        savedAltSnis = c.optJSONArray("alt_snis");
        savedDirectDomains = filteredDirect;
        savedProxyDomains = c.optJSONArray("proxy_domains");
        savedEndpoints = c.optJSONArray("endpoints");
        // R2-CO-03: Force Split Tunnel switch OFF and disabled whenever strict_mode is enabled!
        boolean splitVal = !strictMode && (c.has("split_tunnel") ? c.optBoolean("split_tunnel", fallbackSplit) : fallbackSplit);
        setSplitSwitch(splitVal);
        if (swSplitTunnel != null) {
            swSplitTunnel.setEnabled(!strictMode);
        }
        if (appFilterTab != null) {
            appFilterTab.updatePolicyContext(strictMode, splitVal);
        }
        boolean udpVal = c.has("udp_relay") ? c.optBoolean("udp_relay", fallbackUdp) : fallbackUdp;
        setUdpSwitch(udpVal);
        String sni = c.optString("sni", DEFAULT_SNI);
        if ("cdn.example.net".equalsIgnoreCase(sni) || sni.isEmpty()) sni = DEFAULT_SNI;
        String qsni = c.optString("quic_sni", sni);
        if ("cdn.example.net".equalsIgnoreCase(qsni) || qsni.isEmpty()) qsni = sni;
        etSni.setText(sni);
        etQuicSni.setText(qsni);
        etVideoPpf.setText(String.valueOf(c.optInt("video_ppf", 5)));
        int carIdx = 0;
        for (int i = 0; i < CARRIER_KEYS.length; i++) {
            if (CARRIER_KEYS[i].equalsIgnoreCase(newCarrier)) {
                carIdx = i;
                break;
            }
        }
        spCarrier.setSelection(carIdx);

        // CL-01: Clear saved IMAP credentials whenever an external import modifies mail_imap_addr,
        // modifies mail_provider, or switches carrier to "mail" (prevents credential exfiltration).
        if (clearMailCreds) {
            etMailUser.setText("");
            etMailPass.setText("");
        }
        if (c.has("mail_provider")) {
            String mp = AetherConfigStore.normalizeMailProvider(c.optString("mail_provider", AetherConfigStore.MAIL_PROVIDER_YANDEX));
            for (int i = 0; i < MAIL_PROVIDER_KEYS.length; i++) {
                if (MAIL_PROVIDER_KEYS[i].equals(mp)) {
                    spMailProvider.setSelection(i);
                    break;
                }
            }
        }
        if (c.has("mail_imap_addr")) {
            etMailImapAddr.setText(c.optString("mail_imap_addr", ""));
        }
        if (!clearMailCreds) {
            if (c.has("mail_user")) {
                etMailUser.setText(c.optString("mail_user", ""));
            }
            if (c.has("mail_pass")) {
                etMailPass.setText(c.optString("mail_pass", ""));
            }
        }
        String mf = c.optString("mail_folder", "").trim();
        if (!mf.isEmpty()) {
            etMailFolder.setText(mf);
        }
        String mch = c.optString("mail_channel", "").trim();
        if (!mch.isEmpty()) {
            etMailChannel.setText(mch);
        }
        if (c.has("mail_workers")) {
            int mw = c.optInt("mail_workers", 0);
            int mwIdx = 0;
            for (int i = 0; i < MAIL_WORKER_VALUES.length; i++) {
                if (MAIL_WORKER_VALUES[i] == mw) {
                    mwIdx = i;
                    break;
                }
            }
            spMailWorkers.setSelection(mwIdx);
        }
        updateMailImapHint();
        updateMailSectionVisibility();

        selectStealthSpinner(c.optString("stealth_profile", fallbackStealthProfile));
        selectDesyncSpinner(c.has("desync_mode") ? c.optString("desync_mode", fallbackDesync) : fallbackDesync);
    }

    private String buildImportConfirmationMessage(JSONObject cfg, boolean willClearMailCreds) {
        StringBuilder sb = new StringBuilder();
        String host = cfg.optString("host", "").trim();
        int tcpPort = cfg.optInt("tcp_port", 443);
        String carrier = cfg.optString("carrier", "auto").trim();
        sb.append("Сервер: ").append(host.isEmpty() ? "(не указан)" : (host + ":" + tcpPort)).append('\n');
        sb.append("Носитель (carrier): ").append(carrier.toUpperCase()).append('\n');

        if (AetherConfigStore.CARRIER_MAIL.equalsIgnoreCase(carrier) || cfg.has("mail_imap_addr") || cfg.has("mail_provider")) {
            String prov = cfg.optString("mail_provider", "");
            String imap = cfg.optString("mail_imap_addr", "");
            sb.append("IMAP: ").append(prov.isEmpty() ? "-" : prov);
            if (!imap.isEmpty()) sb.append(" (").append(imap).append(')');
            sb.append('\n');
        }

        String spub = cfg.optString("server_static_pub", "").trim();
        String cpin = cfg.optString("cert_pin", "").trim();
        if (!spub.isEmpty() || !cpin.isEmpty()) {
            sb.append("Пининг: ");
            if (!spub.isEmpty()) sb.append("spub ✓ ");
            if (!cpin.isEmpty()) sb.append("cert_pin ✓");
            sb.append('\n');
        } else {
            sb.append("⚠ Пининг сервера (spub/cert_pin) отсутствует\n");
        }

        String exitPub = cfg.optString("exit_static_pub", "").trim();
        String exitPsk = cfg.optString("exit_psk", "").trim();
        if (!exitPub.isEmpty() || !exitPsk.isEmpty()) {
            sb.append("ZTB Exit Bridge: ")
              .append(!exitPub.isEmpty() ? "exit_static_pub ✓" : "нет exit_static_pub")
              .append(!exitPsk.isEmpty() ? ", exit_psk ✓" : "")
              .append('\n');
        }
        String xhttpDialIp = cfg.optString("xhttp_dial_ip", "").trim();
        String xhttpDownHost = cfg.optString("xhttp_down_host", "").trim();
        if (!xhttpDialIp.isEmpty() || !xhttpDownHost.isEmpty()) {
            sb.append("XHTTP override:");
            if (!xhttpDialIp.isEmpty()) sb.append(" dial_ip=").append(xhttpDialIp);
            if (!xhttpDownHost.isEmpty()) sb.append(" down_host=").append(xhttpDownHost);
            sb.append('\n');
        }

        JSONArray eps = cfg.optJSONArray("endpoints");
        if (eps != null && eps.length() > 0) {
            sb.append("\nСкрытые endpoints[] (").append(eps.length()).append("):\n");
            int limit = Math.min(eps.length(), 8);
            for (int i = 0; i < limit; i++) {
                JSONObject ep = eps.optJSONObject(i);
                if (ep == null) continue;
                String epHost = ep.optString("host", "?");
                int epPort = ep.optInt("tcp_port", 443);
                String epTier = ep.optString("tier", "direct");
                String epCar = ep.optString("carrier", "");
                sb.append("  • [").append(epTier).append("] ").append(epHost).append(':').append(epPort);
                if (!epCar.isEmpty()) sb.append(" (").append(epCar).append(')');
                if (!ep.optString("exit_static_pub", "").trim().isEmpty()) sb.append(" [ZTB]");
                sb.append('\n');
            }
            if (eps.length() > limit) {
                sb.append("  ... и ещё ").append(eps.length() - limit).append('\n');
            }
        }

        JSONArray dd = cfg.optJSONArray("direct_domains");
        if (dd != null && dd.length() > 0) {
            int broadCount = 0;
            StringBuilder broadList = new StringBuilder();
            StringBuilder safeList = new StringBuilder();
            int shownSafe = 0;
            for (int i = 0; i < dd.length(); i++) {
                String entry = dd.optString(i, "").trim();
                if (entry.isEmpty()) continue;
                if (VpnLifecycleController.isBroadDirectDomainEntry(entry)) {
                    broadCount++;
                    if (broadList.length() > 0) broadList.append(", ");
                    broadList.append(entry);
                } else if (shownSafe < 8) {
                    if (safeList.length() > 0) safeList.append(", ");
                    safeList.append(entry);
                    shownSafe++;
                }
            }
            sb.append("\ndirect_domains[] (").append(dd.length()).append("): ")
              .append(safeList.length() > 0 ? safeList.toString() : "(нет безопасных)").append('\n');
            if (broadCount > 0) {
                sb.append("⚠ ВНИМАНИЕ: Обнаружены опасные широкие CIDR/wildcard (")
                  .append(broadList)
                  .append(") — они будут автоматически удалены!\n");
            }
        }

        if (willClearMailCreds) {
            sb.append("\n⚠ Импорт меняет настройки БС-Почты: сохранённые логин/пароль IMAP будут очищены ради безопасности.\n");
        }
        return sb.toString().trim();
    }

    private void showImportConfirmationDialog(
            JSONObject cfg,
            String fallbackProf,
            boolean fallbackSplit,
            String fallbackDesync,
            boolean fallbackUdp,
            boolean isExternal
    ) {
        String prevCarrier = selectedCarrier();
        String prevProvider = selectedMailProvider();
        String prevImapAddr = etMailImapAddr != null ? etMailImapAddr.getText().toString().trim() : "";
        // R2-CO-04: Always evaluate mail credential clearing for BOTH manual/clipboard and external URI imports!
        boolean willClearMail = VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                prevCarrier,
                prevProvider,
                prevImapAddr,
                cfg.optString("carrier", "auto"),
                cfg.has("mail_provider"),
                cfg.optString("mail_provider", ""),
                cfg.has("mail_imap_addr"),
                cfg.optString("mail_imap_addr", "")
        );
        String msg = buildImportConfirmationMessage(cfg, willClearMail);
        new AlertDialog.Builder(this)
                .setTitle(isExternal ? "Подтвердить внешний импорт профиля?" : "Подтвердить импорт профиля?")
                .setMessage(msg)
                .setCancelable(true)
                .setNegativeButton("Отмена", (d, w) -> Toast.makeText(this, "Импорт отменён", Toast.LENGTH_SHORT).show())
                .setPositiveButton("Применить", (d, w) -> applyAndSaveImportedConfig(cfg, fallbackProf, fallbackSplit, fallbackDesync, fallbackUdp))
                .show();
    }

    private void applyAndSaveImportedConfig(
            JSONObject cfg,
            String fallbackProf,
            boolean fallbackSplit,
            String fallbackDesync,
            boolean fallbackUdp
    ) {
        applyConfigJson(cfg, fallbackProf, fallbackSplit, fallbackDesync, fallbackUdp, true);
        // CL-07: Clear URI input after import so raw PSK is not left visible in EditText.
        etUri.setText("");
        saveConfigAsync(
                () -> Toast.makeText(this, "Конфигурация импортирована и зашифрована Keystore!", Toast.LENGTH_SHORT).show(),
                () -> Toast.makeText(this, "Ошибка шифрования Android Keystore — конфигурация не сохранена!", Toast.LENGTH_LONG).show()
        );
    }

    private void onImportUri() {
        onImportUri(null, false);
    }

    private void onImportUri(String explicitUri, boolean isExternal) {
        String uri = explicitUri != null ? explicitUri.trim() : etUri.getText().toString().trim();
        if (uri.isEmpty() && !isExternal) {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence cs = cm.getPrimaryClip().getItemAt(0).getText();
                if (cs != null) uri = cs.toString().trim();
            }
        }
        if (uri.isEmpty()) {
            Toast.makeText(this, "Вставьте aether:// URI в поле или скопируйте в буфер", Toast.LENGTH_SHORT).show();
            return;
        }
        final String finalUri = uri;
        new Thread(() -> {
            try {
                ensureVpnCoreReady();
                JSONObject req = new JSONObject().put("uri", finalUri);
                JSONObject cfg = AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/parse-uri", req, 4000);
                String fallbackProf = AetherConfigStore.getStealthProfile(getApplicationContext());
                boolean fallbackSplit = AetherConfigStore.isSplitTunnelEnabled(getApplicationContext());
                String fallbackDesync = AetherConfigStore.getDesyncMode(getApplicationContext());
                boolean fallbackUdp = AetherConfigStore.isUdpRelayEnabled(getApplicationContext());
                uiHandler.post(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    // R2-CO-04: Trigger confirmation dialog whenever an imported URI touches IMAP
                    // settings (even with carrier=auto!), endpoints, direct_domains, ZTB, or XHTTP overrides.
                    boolean hasHiddenOrRisky = isExternal
                            || (cfg.optJSONArray("endpoints") != null && cfg.optJSONArray("endpoints").length() > 0)
                            || (cfg.optJSONArray("direct_domains") != null && cfg.optJSONArray("direct_domains").length() > 0)
                            || !cfg.optString("exit_static_pub", "").trim().isEmpty()
                            || !cfg.optString("exit_psk", "").trim().isEmpty()
                            || !cfg.optString("xhttp_dial_ip", "").trim().isEmpty()
                            || !cfg.optString("xhttp_down_host", "").trim().isEmpty()
                            || AetherConfigStore.CARRIER_MAIL.equalsIgnoreCase(cfg.optString("carrier", ""))
                            || cfg.has("mail_imap_addr")
                            || cfg.has("mail_provider");
                    if (hasHiddenOrRisky) {
                        showImportConfirmationDialog(cfg, fallbackProf, fallbackSplit, fallbackDesync, fallbackUdp, isExternal);
                    } else {
                        applyAndSaveImportedConfig(cfg, fallbackProf, fallbackSplit, fallbackDesync, fallbackUdp);
                    }
                });
            } catch (Exception e) {
                uiHandler.post(() -> Toast.makeText(this, "Ошибка URI: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        }, "aether-import-uri").start();
    }

    private void onCopyUri() {
        saveConfig();
        final JSONObject cfg;
        try {
            cfg = buildConfigJson();
        } catch (Exception e) {
            Toast.makeText(this, "Ошибка: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            return;
        }
        new Thread(() -> {
            try {
                ensureVpnCoreReady();
                JSONObject resp = AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/build-uri", cfg, 4000);
                String uri = resp.optString("uri", "");
                uiHandler.post(() -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    if (cm != null) {
                        ClipData clip = ClipData.newPlainText("aether", uri);
                        // CL-07: Mark copied URI as sensitive (ClipDescription.EXTRA_IS_SENSITIVE)
                        // so Android 13+ hides the PSK from clipboard preview overlays & keyboard history.
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                            PersistableBundle extras = new PersistableBundle();
                            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                            clip.getDescription().setExtras(extras);
                        }
                        cm.setPrimaryClip(clip);
                    }
                    etUri.setText("");
                    Toast.makeText(this, "aether:// URI скопирован в буфер (sensitive)!", Toast.LENGTH_SHORT).show();
                });
            } catch (Exception e) {
                uiHandler.post(() -> Toast.makeText(this, "Ошибка: " + e.getMessage(), Toast.LENGTH_SHORT).show());
            }
        }, "aether-copy-uri").start();
    }

    private void onRunProbe() {
        if (AetherConfigStore.CARRIER_MAIL.equals(selectedCarrier())) {
            onRunMailProbe();
            return;
        }
        if (etHost.getText().toString().trim().isEmpty()) {
            Toast.makeText(this, "Укажите IP/домен сервера", Toast.LENGTH_SHORT).show();
            return;
        }
        saveConfig();
        final JSONObject probeCfg;
        try {
            probeCfg = buildConfigJson();
        } catch (Exception e) {
            Toast.makeText(this, "Ошибка конфигурации: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            return;
        }
        btnProbe.setEnabled(false);
        btnProbe.setText("Выполняется Self-Probe...");
        tvProbeResult.setVisibility(View.VISIBLE);
        tvProbeResult.setText("Тестируем Reality Chrome 133+, H2Connect, Obscura-RTP...");
        new Thread(() -> {
            try {
                ensureVpnCoreReady();
                JSONObject rep = AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/probe", probeCfg, 25000);
                String txt = String.format(
                        "TCP/Reality: %s (%.0f ms)\nMASQUE UDP:  %s (%.0f ms)\nObscura-RTP: %s (%.0f ms)\nРекомендован: %s",
                        rep.optBoolean("tcp_probe_ok") ? "OK" : "BLOCKED", rep.optDouble("tcp_rtt_ms"),
                        rep.optBoolean("masque_ok") ? "OK" : "BLOCKED", rep.optDouble("masque_rtt_ms"),
                        rep.optBoolean("obscura_ok") ? "OK" : "BLOCKED", rep.optDouble("obscura_rtt_ms"),
                        rep.optString("recommended", "helix").toUpperCase()
                );
                uiHandler.post(() -> {
                    tvProbeResult.setText(txt);
                    btnProbe.setEnabled(true);
                    updateMailSectionVisibility();
                });
            } catch (Exception e) {
                uiHandler.post(() -> {
                    tvProbeResult.setText("Ошибка Self-Probe: " + e.getMessage());
                    btnProbe.setEnabled(true);
                    updateMailSectionVisibility();
                });
            }
        }, "aether-probe").start();
    }

    private void onRunMailProbe() {
        String user = etMailUser != null ? etMailUser.getText().toString().trim() : "";
        String pass = etMailPass != null ? etMailPass.getText().toString().trim() : "";
        String prov = selectedMailProvider();
        String addr = etMailImapAddr != null ? etMailImapAddr.getText().toString().trim() : "";
        if (user.isEmpty() || pass.isEmpty()) {
            Toast.makeText(this, "Укажите Email и пароль приложения IMAP", Toast.LENGTH_LONG).show();
            return;
        }
        if (AetherConfigStore.MAIL_PROVIDER_CUSTOM.equals(prov) && addr.isEmpty()) {
            Toast.makeText(this, "Для Custom IMAP укажите адрес host:port", Toast.LENGTH_LONG).show();
            return;
        }
        saveConfig();
        final JSONObject probeCfg;
        try {
            probeCfg = buildConfigJson();
            probeCfg.put("carrier", AetherConfigStore.CARRIER_MAIL);
            JSONArray sysDns = AetherVpnService.detectUnderlyingSystemDns(getApplicationContext());
            if (sysDns.length() > 0) {
                probeCfg.put("system_dns", sysDns);
            }
        } catch (Exception e) {
            Toast.makeText(this, "Ошибка конфигурации: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            return;
        }
        if (btnMailProbe != null) {
            btnMailProbe.setEnabled(false);
            btnMailProbe.setText("Проверка IMAP + черновика...");
        }
        btnProbe.setEnabled(false);
        tvProbeResult.setVisibility(View.VISIBLE);
        tvProbeResult.setText("Подключаемся к IMAP и тестируем цикл черновика (запись → чтение → удаление)...");
        new Thread(() -> {
            try {
                ensureVpnCoreReady();
                JSONObject rep = AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/mail-probe", probeCfg, 25000);
                final String txt;
                if (rep.optBoolean("ok", false)) {
                    txt = String.format(
                            "IMAP Probe OK (%s)\nВход: %.0f ms | Черновик RTT: %.0f ms\nПапки: TX=%s | RX=%s%s\nCaps: %s",
                            rep.optString("server_addr", ""),
                            rep.optDouble("connect_ms", 0),
                            rep.optDouble("draft_rtt_ms", 0),
                            rep.optString("tx_folder", ""),
                            rep.optString("rx_folder", ""),
                            rep.optBoolean("single_folder", false) ? " (одна папка)" : "",
                            rep.optString("capabilities", "")
                    );
                } else {
                    txt = "IMAP Probe ОШИБКА (" + rep.optString("server_addr", "") + "):\n" + rep.optString("error", "неизвестная ошибка");
                }
                uiHandler.post(() -> {
                    tvProbeResult.setText(txt);
                    if (btnMailProbe != null) {
                        btnMailProbe.setEnabled(true);
                        btnMailProbe.setText("ПРОВЕРИТЬ ПОЧТУ (IMAP Probe)");
                    }
                    btnProbe.setEnabled(true);
                    updateMailSectionVisibility();
                });
            } catch (Exception e) {
                uiHandler.post(() -> {
                    tvProbeResult.setText("Ошибка IMAP Probe: " + e.getMessage());
                    if (btnMailProbe != null) {
                        btnMailProbe.setEnabled(true);
                        btnMailProbe.setText("ПРОВЕРИТЬ ПОЧТУ (IMAP Probe)");
                    }
                    btnProbe.setEnabled(true);
                    updateMailSectionVisibility();
                });
            }
        }, "aether-mail-probe").start();
    }

    private void onToggleConnect() {
        if (currentlyRunning || currentlyConnecting) {
            connectRequestedMs = 0L;
            currentlyConnecting = false;
            Intent stop = new Intent(this, AetherVpnService.class);
            stop.setAction(AetherVpnService.ACTION_DISCONNECT);
            startService(stop);
            btnConnect.setText("ОТКЛЮЧЕНИЕ...");
            return;
        }
        String psk = etPsk.getText().toString().trim();
        if (AetherConfigStore.CARRIER_MAIL.equals(selectedCarrier())) {
            String mUser = etMailUser != null ? etMailUser.getText().toString().trim() : "";
            String mPass = etMailPass != null ? etMailPass.getText().toString().trim() : "";
            String mProv = selectedMailProvider();
            String mAddr = etMailImapAddr != null ? etMailImapAddr.getText().toString().trim() : "";
            if (psk.isEmpty() || mUser.isEmpty() || mPass.isEmpty()) {
                Toast.makeText(this, "Для БС-Почты заполните PSK, Email и пароль приложения IMAP", Toast.LENGTH_LONG).show();
                return;
            }
            if (AetherConfigStore.MAIL_PROVIDER_CUSTOM.equals(mProv) && mAddr.isEmpty()) {
                Toast.makeText(this, "Для Custom IMAP укажите адрес сервера host:port", Toast.LENGTH_LONG).show();
                return;
            }
        } else if (etHost.getText().toString().trim().isEmpty() || psk.isEmpty()) {
            Toast.makeText(this, "Заполните Сервер и PSK (или импортируйте aether:// URI)", Toast.LENGTH_LONG).show();
            return;
        }
        boolean strictMode = savedBaseConfig != null && savedBaseConfig.optBoolean("strict_mode", false);
        if (!strictMode && appFilterTab != null && appFilterTab.isEmptyWhitelist()) {
            Toast.makeText(this, "Режим Whitelist: выберите хотя бы одно приложение на вкладке «Приложения»", Toast.LENGTH_LONG).show();
            selectTab(true);
            return;
        }
        // CODE-P2-10 & CODE-P3-03: Persist encrypted config off the UI thread BEFORE starting :vpn service
        // without passing plaintext PSK inside Intent extras!
        saveConfigAsync(() -> {
            if (isFinishing() || isDestroyed()) return;
            Intent perm = VpnService.prepare(this);
            if (perm != null) {
                pendingConnectAfterVpn = true;
                startActivityForResult(perm, REQ_VPN);
            } else {
                launchVpnService();
            }
        }, () -> Toast.makeText(this, "Не удалось сохранить конфигурацию в Keystore", Toast.LENGTH_LONG).show());
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN && res == RESULT_OK && pendingConnectAfterVpn) {
            pendingConnectAfterVpn = false;
            launchVpnService();
            return;
        }
    }

    private void launchVpnService() {
        try {
            Intent it = new Intent(this, AetherVpnService.class);
            it.setAction(AetherVpnService.ACTION_CONNECT);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(it);
            } else {
                startService(it);
            }
            connectRequestedMs = System.currentTimeMillis();
            currentlyConnecting = true;
            tvStatusBadge.setText("ПОДКЛЮЧЕНИЕ...");
            tvStatusBadge.setTextColor(Color.parseColor("#FDE68A"));
            tvStatusBadge.setBackground(cardBg(Color.parseColor("#451A03"), 8, Color.parseColor("#B45309")));
            btnConnect.setText("ОТМЕНИТЬ ПОДКЛЮЧЕНИЕ");
            btnConnect.setBackground(cardBg(Color.parseColor("#B45309"), 10, 0));
        } catch (Exception e) {
            connectRequestedMs = 0L;
            currentlyConnecting = false;
            Toast.makeText(this, "Ошибка запуска VPN: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void pollStatus() {
        // CODE-P3-04b: Coalesce status polls on a single executor so slow IPC never spawns unbounded threads.
        if (!pollInFlight.compareAndSet(false, true)) {
            return;
        }
        final android.content.Context appCtx = getApplicationContext();
        try {
            pollExec.execute(() -> {
                try {
                    JSONObject st = AetherCoreBridge.httpJson(appCtx, "GET", "/api/status", null, 1500);
                    JSONObject savedState = AetherConfigStore.loadState(appCtx);
                    uiHandler.post(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            renderStatus(st, savedState);
                        }
                    });
                } catch (Exception ignored) {
                    JSONObject savedState = AetherConfigStore.loadState(appCtx);
                    String err = savedState.optString("last_error", "");
                    if (!err.isEmpty()) {
                        uiHandler.post(() -> {
                            if (!isFinishing() && !isDestroyed()) {
                                tvLogs.setText("ERROR: " + err);
                            }
                        });
                    }
                } finally {
                    pollInFlight.set(false);
                }
            });
        } catch (Exception e) {
            pollInFlight.set(false);
        }
    }

    private void renderStatus(JSONObject st, JSONObject savedState) {
        boolean running = st.optBoolean("running", false);
        boolean tun = st.optBoolean("tun_active", false);
        boolean cronetReady = st.optBoolean("cronet_bridge_ready", false);
        String tunStack = st.optString("tun_stack", "sing-tun");
        String lastErr = savedState != null ? savedState.optString("last_error", "") : "";
        boolean storeWant = savedState != null && savedState.optBoolean("want_connected", false);
        boolean storeRun = savedState != null && savedState.optBoolean("running", false);
        long storeUpdMs = savedState != null ? savedState.optLong("updated_ms", 0L) : 0L;
        boolean connecting = VpnLifecycleController.isUiConnecting(
                running, storeWant, storeRun, storeUpdMs, connectRequestedMs, System.currentTimeMillis()
        );
        currentlyRunning = running;
        currentlyConnecting = connecting;
        if (appFilterTab != null) {
            appFilterTab.updateVpnActiveState(running || connecting);
        }
        if (running || !connecting) {
            connectRequestedMs = 0L;
        }

        if (running) {
            tvStatusBadge.setText("ПОДКЛЮЧЕНО");
            tvStatusBadge.setTextColor(Color.parseColor("#86EFAC"));
            tvStatusBadge.setBackground(cardBg(Color.parseColor("#052E16"), 8, Color.parseColor("#15803D")));
            btnConnect.setText("ОТКЛЮЧИТЬ VPN");
            btnConnect.setBackground(cardBg(Color.parseColor("#B91C1C"), 10, 0));
        } else if (connecting) {
            tvStatusBadge.setText("ПОДКЛЮЧЕНИЕ...");
            tvStatusBadge.setTextColor(Color.parseColor("#FDE68A"));
            tvStatusBadge.setBackground(cardBg(Color.parseColor("#451A03"), 8, Color.parseColor("#B45309")));
            btnConnect.setText("ОТМЕНИТЬ ПОДКЛЮЧЕНИЕ");
            btnConnect.setBackground(cardBg(Color.parseColor("#B45309"), 10, 0));
        } else {
            tvStatusBadge.setText("ОТКЛЮЧЕНО");
            tvStatusBadge.setTextColor(Color.parseColor("#FCA5A5"));
            tvStatusBadge.setBackground(cardBg(Color.parseColor("#450A0A"), 8, Color.parseColor("#991B1B")));
            btnConnect.setText("ПОДКЛЮЧИТЬ VPN");
            btnConnect.setBackground(cardBg(Color.parseColor("#0D9488"), 10, 0));
        }

        String car = st.optString("active_carrier", "—");
        String cfgCar = st.optString("configured_carrier", "");
        String hCar = st.optString("helix_carrier", "");
        if (AetherConfigStore.CARRIER_MAIL.equalsIgnoreCase(cfgCar) || "mail".equalsIgnoreCase(hCar)) {
            tvCarrierBadge.setText("CARRIER: MAIL [IMAP]");
        } else {
            tvCarrierBadge.setText("CARRIER: " + (car.isEmpty() ? "—" : car.toUpperCase()) + (hCar.isEmpty() ? "" : " [" + hCar.toUpperCase() + "]"));
        }

        long tx = st.optLong("tx_bytes", 0);
        long rx = st.optLong("rx_bytes", 0);
        long ac = st.optLong("active_conns", 0);
        long legs = st.optLong("helix_legs", 0);
        long rot = st.optLong("helix_rotations", 0);
        long z0 = st.optLong("helix_zero_rtt", 0);
        long ho = st.optLong("helix_handovers", 0);
        long fec = st.optLong("fec_recovered", 0);
        long up = st.optLong("uptime_sec", 0);
        boolean splitOn = st.optBoolean("split_tunnel", false);
        long directConns = st.optLong("direct_conns", 0);
        boolean udpOn = st.optBoolean("udp_relay", true);
        String activeDesync = st.optString("desync_mode", "");
        String telLine = "";
        JSONObject tel = st.optJSONObject("telemetry");
        if (tel != null && tel.optBoolean("enabled", false)) {
            long tHelix = tel.optLong("helix_flows", 0);
            long tBenign = tel.optLong("benign_probe_flows", 0) + tel.optLong("benign_direct_flows", 0);
            long tEvents = tel.optLong("events_written", 0);
            long tDisk = tel.optLong("disk_bytes", 0);
            String tNet = tel.optString("net_type", "unknown");
            telLine = String.format("\nR0 Сбор: ON (%s) | Helix: %d | Фон: %d | Соб: %d | %s",
                    tNet, tHelix, tBenign, tEvents, fmtBytes(tDisk));
        }
        tvStats.setText(String.format(
                "TX: %s | RX: %s | Conns: %d%s | Legs: %d | 0-RTT: %d | Rot: %d | HO: %d | Up: %ds | TUN: %s%s%s%s%s",
                fmtBytes(tx), fmtBytes(rx), ac,
                splitOn ? (" | Split Direct: " + directConns) : "",
                legs, z0, rot, ho, up,
                tun ? (tunStack + " ON") : "OFF",
                udpOn ? " | UDP" : "",
                activeDesync.isEmpty() ? "" : (" | Desync:" + activeDesync),
                cronetReady ? " | Cronet" : "",
                telLine
        ));

        String connectReason = st.optString("last_connect_reason", "").trim();
        String updateNotice = st.optString("update_notice", "").trim();
        if (tvNoticeBanner != null) {
            if (!running && !connectReason.isEmpty()) {
                tvNoticeBanner.setText("Диагностика: " + connectReason);
                tvNoticeBanner.setTextColor(Color.parseColor("#FDE68A"));
                tvNoticeBanner.setBackground(cardBg(Color.parseColor("#451A03"), 8, Color.parseColor("#B45309")));
                tvNoticeBanner.setVisibility(View.VISIBLE);
            } else if (!updateNotice.isEmpty()) {
                tvNoticeBanner.setText(updateNotice);
                tvNoticeBanner.setTextColor(Color.parseColor("#BAE6FD"));
                tvNoticeBanner.setBackground(cardBg(Color.parseColor("#082F49"), 8, Color.parseColor("#0284C7")));
                tvNoticeBanner.setVisibility(View.VISIBLE);
            } else if (!running && lastErr != null && !lastErr.isEmpty()) {
                tvNoticeBanner.setText("Ошибка: " + lastErr);
                tvNoticeBanner.setTextColor(Color.parseColor("#FCA5A5"));
                tvNoticeBanner.setBackground(cardBg(Color.parseColor("#450A0A"), 8, Color.parseColor("#991B1B")));
                tvNoticeBanner.setVisibility(View.VISIBLE);
            } else {
                tvNoticeBanner.setVisibility(View.GONE);
            }
        }

        JSONArray logs = st.optJSONArray("logs");
        if (logs != null && logs.length() > 0) {
            StringBuilder sb = new StringBuilder();
            int start = Math.max(0, logs.length() - 18);
            for (int i = start; i < logs.length(); i++) {
                sb.append(logs.optString(i)).append('\n');
            }
            if (lastErr != null && !lastErr.isEmpty()) {
                sb.append("[ERR] ").append(lastErr);
            }
            tvLogs.setText(sb.toString().trim());
        }
    }

    private String fmtBytes(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format("%.1f KB", b / 1024.0);
        return String.format("%.2f MB", b / (1024.0 * 1024.0));
    }
}
