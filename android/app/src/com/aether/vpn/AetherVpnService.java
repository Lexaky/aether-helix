package com.aether.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.List;
import java.util.Set;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Persistent foreground VpnService running in dedicated process (:vpn) with stopWithTask=false.
 * - Sole owner of libaether_core.so and Android 14+ CronetCarrier bridge.
 * - AUD-22 hardened: registerDefaultNetworkCallback (active handle tracking), strict abort on
 *   sendTunFd failure (zero silent blackhole), no setMetered(false), native sing-tun /30 + /126 MTU=9000.
 */
public class AetherVpnService extends VpnService {
    private static final String TAG = "AetherVpnService";
    public static final String ACTION_CONNECT = "com.aether.vpn.CONNECT";
    public static final String ACTION_DISCONNECT = "com.aether.vpn.DISCONNECT";
    public static final String ACTION_BIND_CORE = "com.aether.vpn.BIND_CORE";
    public static final String EXTRA_CONFIG_JSON = "config_json";

    private static final String CHANNEL_ID = "aether_vpn_channel";
    private static final int NOTIF_ID = 101;

    private final Object tunLock = new Object();
    private ParcelFileDescriptor vpnInterface;
    private ConnectivityManager.NetworkCallback netCallback;
    private static volatile Network lastPhysicalNetwork = null;

    // CODE-P1-09, M-16 & V2 §E4: Pure-Java VpnLifecycleController owns monotonic sessionGen,
    // destroyed guard, connect/disconnect/revoke transitions, and 750ms debounced network transitions
    // so production lifecycle invariants are directly unit-tested in JVM CI.
    private final VpnLifecycleController lifecycle = new VpnLifecycleController();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService lifecycleExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-vpn-lifecycle");
        t.setDaemon(true);
        return t;
    });

    public static volatile boolean isVpnRunning = false;
    public static volatile boolean isConnecting = false;
    public static volatile String activeCarrierLabel = "";
    public static volatile String activeHostLabel = "";
    public static volatile String lastError = "";

    @Override
    public IBinder onBind(Intent intent) {
        if (intent != null && ACTION_BIND_CORE.equals(intent.getAction())) {
            // Warm up libaether_core.so EXCLUSIVELY inside the persistent :vpn process!
            new Thread(() -> AetherCoreBridge.ensureCoreRunning(getApplicationContext()), "aether-warm-core").start();
            return new Binder();
        }
        return super.onBind(intent);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;

        if (ACTION_DISCONNECT.equals(action)) {
            requestDisconnect(false, "");
            return START_NOT_STICKY;
        }

        if (ACTION_CONNECT.equals(action)) {
            final long myGen = lifecycle.beginConnect();
            syncStaticState();
            if (!startForegroundCompat("Подключение к Aether-Helix v8.4.0...")) {
                lifecycle.markConnectFailed(myGen, "Android запретил запуск foreground-сервиса");
                syncStaticState();
                AetherConfigStore.saveState(getApplicationContext(), false, false, "", "", lastError);
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            // CODE-P2-10 & CODE-P3-03: Never pass plaintext PSK in Intent extras or block main thread with Keystore I/O.
            lifecycleExec.execute(() -> {
                if (isStaleGen(myGen)) return;
                AetherConfigStore.saveState(getApplicationContext(), true, false, "", "", "");
                String cfgJson = AetherConfigStore.loadConfigJson(getApplicationContext());
                if (isStaleGen(myGen)) return;
                if (cfgJson == null || cfgJson.trim().isEmpty()) {
                    lifecycle.markConnectFailed(myGen, "Конфигурация не задана");
                    syncStaticState();
                    AetherConfigStore.saveState(getApplicationContext(), false, false, "", "", lastError);
                    disconnectVpnSerialized(true, myGen);
                    return;
                }
                connectVpnSerialized(cfgJson, myGen);
            });
            return START_STICKY;
        }

        // Case: intent == null (Android START_STICKY background restart) OR Always-On VPN launch!
        // M-16: Always call startForegroundCompat synchronously in onStartCommand wrapped in try/catch
        // for ForegroundServiceStartNotAllowedException (Android 14/15 crash fix).
        final boolean alwaysOn = VpnService.SERVICE_INTERFACE.equals(action);
        final long myGen = lifecycle.nextSessionGen();
        if (!startForegroundCompat("Восстановление Aether-Helix v8.4.0...")) {
            Log.w(TAG, "Background FGS start disallowed by system (alwaysOn=" + alwaysOn + "); stopping cleanly");
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        lifecycleExec.execute(() -> {
            if (isStaleGen(myGen)) return;
            if (alwaysOn || AetherConfigStore.isWantConnected(getApplicationContext())) {
                String savedCfg = AetherConfigStore.loadConfigJson(getApplicationContext());
                if (isStaleGen(myGen)) return;
                if (!savedCfg.isEmpty()) {
                    Log.i(TAG, "Auto-restoring background VPN (alwaysOn=" + alwaysOn + ")");
                    connectVpnSerialized(savedCfg, myGen);
                    return;
                }
            }
            if (!isStaleGen(myGen)) {
                mainHandler.post(() -> {
                    if (!isStaleGen(myGen)) {
                        stopForeground(STOP_FOREGROUND_REMOVE);
                        stopSelf(startId);
                    }
                });
            }
        });
        return START_STICKY;
    }

    private boolean isStaleGen(long myGen) {
        return lifecycle.isStale(myGen);
    }

    private void syncStaticState() {
        isConnecting = lifecycle.isConnecting();
        isVpnRunning = lifecycle.isRunning();
        activeCarrierLabel = lifecycle.getActiveCarrier();
        activeHostLabel = lifecycle.getActiveHost();
        lastError = lifecycle.getLastError();
    }

    private void requestDisconnect(boolean preserveError, String overrideError) {
        final long myGen = lifecycle.beginDisconnect(preserveError, overrideError);
        syncStaticState();
        // Immediately release TUN & network callback; serialize /api/stop strictly on lifecycleExec
        // with sessionGen verification (eliminates fastStopExec vs Connect zombie VPN race, M-16).
        unregisterNetworkCallback();
        closeInterfaceOnly();
        lifecycleExec.execute(() -> disconnectVpnSerialized(preserveError || (overrideError != null && !overrideError.isEmpty()), myGen));
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        Log.i(TAG, "UI task removed; keeping persistent :vpn service alive (running=" + isVpnRunning + ")");
        if (isVpnRunning) {
            AetherTileService.requestRefresh(this);
        }
    }

    // Lazy inner helper so ForegroundServiceStartNotAllowedException (API 31+) never causes
    // class verification issues on Android 8-11 (minSdk=26).
    private static final class Api31ForegroundHelper {
        static boolean start(AetherVpnService svc, int notifId, Notification notif) {
            try {
                if (Build.VERSION.SDK_INT >= 34) {
                    svc.startForeground(notifId, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
                } else {
                    svc.startForeground(notifId, notif);
                }
                return true;
            } catch (android.app.ForegroundServiceStartNotAllowedException e) {
                Log.e(TAG, "ForegroundServiceStartNotAllowedException: " + e.getMessage());
                return false;
            } catch (SecurityException | IllegalStateException e) {
                Log.e(TAG, "startForeground rejected: " + e.getMessage());
                return false;
            }
        }
    }

    // Lazy inner helper for API 33+ Builder.excludeRoute(IpPrefix) so Wi-Fi LAN / link-local / multicast
    // subnets bypass tun0 cleanly without breaking class verification on Android 8-12 (minSdk=26).
    private static final class Api33RouteHelper {
        private static final String[][] EXCLUDE_CIDRS = {
                {"192.168.0.0", "16"},
                {"172.16.0.0", "12"},
                {"169.254.0.0", "16"},
                {"224.0.0.0", "4"},
                {"255.255.255.255", "32"},
                {"fe80::", "10"},
                {"ff00::", "8"}
        };

        static void excludeLocalSubnets(VpnService.Builder b) {
            for (String[] cidr : EXCLUDE_CIDRS) {
                try {
                    InetAddress addr = InetAddress.getByName(cidr[0]);
                    b.excludeRoute(new IpPrefix(addr, Integer.parseInt(cidr[1])));
                } catch (Exception e) {
                    Log.w(TAG, "excludeRoute " + cidr[0] + "/" + cidr[1] + " warning: " + e.getMessage());
                }
            }
        }
    }

    private boolean startForegroundCompat(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "Aether Stealth VPN", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, AetherVpnService.class);
        stopIntent.setAction(ACTION_DISCONNECT);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder nb = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Aether-Helix v8.4.0")
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_qs_aether)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setContentIntent(pi)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "Отключить", stopPi).build());
        if (Build.VERSION.SDK_INT >= 31) {
            nb.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        Notification notif = nb.build();

        if (Build.VERSION.SDK_INT >= 31) {
            return Api31ForegroundHelper.start(this, NOTIF_ID, notif);
        }
        try {
            startForeground(NOTIF_ID, notif);
            return true;
        } catch (Exception e) {
            Log.e(TAG, "startForeground failed: " + e.getMessage());
            return false;
        }
    }

    // M-16: Browsers (e.g. com.yandex.browser) are intentionally EXCLUDED from BYPASS_RU_PACKAGES
    // so browser traffic passes through TUN and honors per-domain/SNI Split Tunneling!
    private static final String[] BYPASS_RU_PACKAGES = {
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android",
            "ru.nspk.mirpay",
            "ru.rostel",
            "ru.gosuslugi.pos",
            "ru.ozon.app.android",
            "com.wildberries.ru",
            "ru.yandex.taxi",
            "ru.yandex.yandexmaps",
            "ru.yandex.music",
            "ru.yandex.searchplugin",
            "com.vkontakte.android",
            "com.avito.android",
            "ru.dublgis.dgismobile",
            "ru.mail.mailapp",
            "ru.ok.android",
            "ru.kinopoisk",
            "ru.mw"
    };

    private void connectVpnSerialized(String cfgJson, long myGen) {
        PowerManager.WakeLock wl = null;
        ParcelFileDescriptor localVpn = null;
        try {
            if (isStaleGen(myGen)) return;
            isConnecting = true;
            lastError = "";
            AetherTileService.requestRefresh(this);

            JSONObject cfg = new JSONObject(cfgJson);
            boolean isMailCarrier = AetherConfigStore.CARRIER_MAIL.equalsIgnoreCase(cfg.optString("carrier", "").trim());

            try {
                PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
                if (pm != null) {
                    wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "aether:connect");
                    wl.acquire(isMailCarrier ? 45_000L : 25_000L);
                }
            } catch (Exception ignored) {}

            if (isStaleGen(myGen)) return;
            if (!AetherCoreBridge.ensureCoreRunning(this)) {
                throw new Exception("Не удалось запустить нативное ядро libaether_core.so");
            }
            if (isStaleGen(myGen)) return;

            if (!cfg.has("stealth_profile")) {
                cfg.put("stealth_profile", AetherConfigStore.getStealthProfile(this));
            }
            if (!cfg.has("desync_mode")) {
                String dm = AetherConfigStore.getDesyncMode(this);
                if (!dm.isEmpty()) {
                    cfg.put("desync_mode", dm);
                }
            }
            boolean strictMode = cfg.optBoolean("strict_mode", false);
            boolean splitTunnel = cfg.has("split_tunnel")
                    ? cfg.optBoolean("split_tunnel", AetherConfigStore.DEFAULT_SPLIT_TUNNEL)
                    : AetherConfigStore.isSplitTunnelEnabled(this);
            // R2-CO-03: StrictMode forces split_tunnel=false so zero bypass apps or local subnets escape tun0.
            if (strictMode) {
                splitTunnel = false;
            }
            cfg.put("strict_mode", strictMode);
            cfg.put("split_tunnel", splitTunnel);
            boolean udpRelay = cfg.has("udp_relay")
                    ? cfg.optBoolean("udp_relay", AetherConfigStore.DEFAULT_UDP_RELAY)
                    : AetherConfigStore.isUdpRelayEnabled(this);
            cfg.put("udp_relay", udpRelay);
            // CL-06: Android TUN never uses local SOCKS5/HTTP TCP proxies — leave empty so libaether_core.so
            // does not open unauthenticated 127.0.0.1:10808 / :10809 listeners to third-party apps.
            cfg.put("socks_addr", "");
            cfg.put("http_addr", "");
            cfg.put("net_type", detectCurrentUnderlyingNetType());
            JSONArray sysDns = detectUnderlyingSystemDns(this);
            if (sysDns.length() > 0) {
                cfg.put("system_dns", sysDns);
            }

            // CL-10: Keep any existing tun0 interface active across reconnect until the replacement
            // Builder.establish() succeeds atomically (eliminates 25-35s cleartext leak gap!).
            // Our own package is excluded via addDisallowedApplication(), so /api/start dials out
            // over physical Wi-Fi/LTE cleanly even while the previous tun0 protects other apps.
            if (isStaleGen(myGen)) return;

            JSONObject status = AetherCoreBridge.httpJson(this, "POST", "/api/start", cfg, isMailCarrier ? 35000 : 25000);
            if (isStaleGen(myGen)) {
                handleStaleConnect(myGen, false);
                return;
            }
            String activeCar = status.optString("active_carrier", "helix");
            String configuredCar = status.optString("configured_carrier", cfg.optString("carrier", ""));
            String carrier = AetherConfigStore.CARRIER_MAIL.equalsIgnoreCase(configuredCar) ? "mail" : activeCar;
            String host = status.optString("server_host", "").trim();
            if (host.isEmpty()) {
                host = isMailCarrier
                        ? AetherConfigStore.defaultMailImapAddr(cfg.optString("mail_provider", AetherConfigStore.MAIL_PROVIDER_YANDEX))
                        : cfg.optString("host", "").trim();
            }

            // Step 2: Establish Android TUN interface for pure user-space sing-tun gVisor stack.
            // Do NOT set setHttpProxy(127.0.0.1:10809): all HTTP/HTTPS/raw TCP flows uniformly through
            // gVisor L3 TUN + DNS/SNI Split Tunneling (avoids ColorOS/Android NetworkMonitor proxy conflicts).
            Builder b = new Builder();
            b.setSession("Aether-Helix v8.4.0");
            b.setMtu(9000);
            b.addAddress("10.88.0.1", 30);
            b.addRoute("0.0.0.0", 0);
            b.addDnsServer("1.1.1.1");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                b.setUnderlyingNetworks(null); // Seamless Android 10+ Wi-Fi <-> LTE roaming; inherits metered status (AUD-22)
            }
            // Dual-stack IPv6 TUN capture closes Russian LTE/5G & GPON Wi-Fi IPv6 bypass leaks.
            // CL-10 + R2-CO-03: Fail closed under strict_mode if IPv6 route cannot be established;
            // otherwise track failure explicitly and notify Go core to suppress AAAA/HTTPS/SVCB records.
            boolean ipv6Disabled = false;
            try {
                b.addAddress("fd88::1", 126);
                b.addRoute("::", 0);
                b.addDnsServer("2606:4700:4700::1111");
            } catch (Exception e) {
                if (strictMode) {
                    throw new Exception("StrictMode: не удалось настроить IPv6-маршрут TUN (" + e.getMessage() + ")");
                }
                ipv6Disabled = true;
                Log.w(TAG, "IPv6 TUN route failed (enabling Go AAAA/HTTPS/SVCB suppression): " + e.getMessage());
            }
            // Per-app Blacklist/Whitelist + built-in Split Tunneling + R2-CO-03 StrictMode enforcement.
            // VpnLifecycleController.resolveAppFilterPlan guarantees mutually exclusive addAllowedApplication
            // vs addDisallowedApplication calls (never mixed) and excludes our own package from TUN loops.
            String appFilterMode = AetherConfigStore.getAppFilterMode(this);
            Set<String> userFilterApps = AetherConfigStore.getAppFilterPackages(this, appFilterMode);
            VpnLifecycleController.AppFilterPlan appPlan = VpnLifecycleController.resolveAppFilterPlan(
                    appFilterMode,
                    userFilterApps,
                    getPackageName(),
                    splitTunnel,
                    strictMode,
                    BYPASS_RU_PACKAGES
            );
            if (appPlan.error != null) {
                throw new Exception(appPlan.error);
            }
            if (splitTunnel && !strictMode && Build.VERSION.SDK_INT >= 33) {
                Api33RouteHelper.excludeLocalSubnets(b);
            }
            String appFilterBadge = "";
            if (appPlan.useAllowedList) {
                int appliedAllowed = 0;
                for (String pkg : appPlan.packages) {
                    try {
                        b.addAllowedApplication(pkg);
                        appliedAllowed++;
                    } catch (Exception ignored) {}
                }
                if (appliedAllowed == 0) {
                    throw new Exception("Режим Whitelist: ни одно из выбранных приложений не найдено — выберите приложения на вкладке «Приложения»");
                }
                appFilterBadge = " • WL:" + appliedAllowed;
                Log.i(TAG, "Per-app VPN filter: WHITELIST (" + appliedAllowed + "/" + appPlan.packages.size() + " apps routed via VPN)");
            } else {
                for (String pkg : appPlan.packages) {
                    try {
                        b.addDisallowedApplication(pkg);
                    } catch (Exception e) {
                        if (getPackageName().equals(pkg)) {
                            Log.w(TAG, "addDisallowedApplication self warning: " + e.getMessage());
                        }
                    }
                }
                if (!strictMode && !userFilterApps.isEmpty()) {
                    appFilterBadge = " • BL:" + userFilterApps.size();
                }
                Log.i(TAG, "Per-app VPN filter: BLACKLIST (user=" + userFilterApps.size() + ", totalDisallowed=" + appPlan.packages.size() + ", split=" + splitTunnel + ", strict=" + strictMode + ")");
            }

            localVpn = b.establish();
            if (localVpn == null) {
                throw new Exception("Android VpnService.establish() вернул null (нет разрешения VPN)");
            }
            ParcelFileDescriptor prevVpn;
            synchronized (tunLock) {
                if (isStaleGen(myGen)) {
                    if (lifecycle.isSupersededByConnect(myGen)) {
                        // R2-CO-10: b.establish() already replaced kernel tun0 atomically; preserve localVpn
                        // inside vpnInterface so tun0 stays active until the newer ACTION_CONNECT swaps it!
                        prevVpn = vpnInterface;
                        vpnInterface = localVpn;
                        if (prevVpn != null && prevVpn != localVpn) {
                            try { prevVpn.close(); } catch (Exception ignored) {}
                        }
                        return;
                    }
                    try { localVpn.close(); } catch (Exception ignored) {}
                    localVpn = null;
                    handleStaleConnect(myGen, true);
                    return;
                }
                prevVpn = vpnInterface;
                vpnInterface = localVpn;
            }
            // Atomically replaced old tun0 -> now safe to close previous descriptor.
            if (prevVpn != null && prevVpn != localVpn) {
                try { prevVpn.close(); } catch (Exception ignored) {}
            }

            // CL-10: Inform Go core whether IPv6 TUN capture succeeded so AAAA/HTTPS/SVCB records are
            // filtered (NODATA) whenever IPv6 route installation failed.
            try {
                JSONObject tunCfg = new JSONObject();
                tunCfg.put("ipv6_disabled", ipv6Disabled);
                AetherCoreBridge.httpJson(this, "POST", "/api/tun-config", tunCfg, 2000);
            } catch (Exception e) {
                Log.w(TAG, "POST /api/tun-config warning: " + e.getMessage());
            }

            // Step 3: Immediately attach TUN fd to user-space sing-tun gVisor stack inside libaether_core.so
            // (zero sleep needed because gVisor reads/writes raw IP frames directly on the TUN fd).
            // AUD-22 + CODE-P1-09: Use synchronized local ParcelFileDescriptor snapshot (zero NPE!)
            // and NEVER leave tun0 open as a silent blackhole if sendTunFd fails!
            ParcelFileDescriptor activePfd;
            synchronized (tunLock) {
                activePfd = vpnInterface;
            }
            if (activePfd == null || isStaleGen(myGen)) {
                handleStaleConnect(myGen, true);
                return;
            }
            boolean tunOk = AetherCoreBridge.sendTunFd(this, activePfd.getFileDescriptor());
            if (!tunOk) {
                throw new Exception("Не удалось подключить TUN fd к sing-tun gVisor (отмена во избежание blackhole)");
            }
            if (isStaleGen(myGen)) {
                handleStaleConnect(myGen, true);
                return;
            }

            if (!lifecycle.markConnected(myGen, carrier, host)) {
                handleStaleConnect(myGen, true);
                return;
            }
            syncStaticState();
            registerDefaultNetworkMonitor(myGen);
            if (isStaleGen(myGen)) {
                unregisterNetworkCallback();
                handleStaleConnect(myGen, true);
                return;
            }
            AetherConfigStore.saveState(this, true, true, carrier, host, "");
            final String notifText = "Подключено [" + carrier.toUpperCase() + "] • " + host + appFilterBadge;
            mainHandler.post(() -> {
                if (!isStaleGen(myGen)) {
                    startForegroundCompat(notifText);
                }
            });
            AetherTileService.requestRefresh(this);
        } catch (Exception e) {
            if (isStaleGen(myGen)) {
                // R2-CO-10: Do NOT tear down the live vpnInterface when superseded by a newer ACTION_CONNECT!
                if (!lifecycle.isSupersededByConnect(myGen)) {
                    closeInterfaceOnly();
                }
                return;
            }
            Log.e(TAG, "connectVpn failed", e);
            String errMsg = e.getMessage() != null ? e.getMessage() : e.toString();
            lifecycle.markConnectFailed(myGen, errMsg);
            syncStaticState();
            AetherConfigStore.saveState(this, false, false, "", "", lastError);
            disconnectVpnSerialized(true, myGen);
        } finally {
            lifecycle.finishConnectAttempt(myGen);
            syncStaticState();
            if (wl != null && wl.isHeld()) {
                try { wl.release(); } catch (Exception ignored) {}
            }
        }
    }

    private String classifyNetworkCaps(NetworkCapabilities caps) {
        if (caps == null) return "unknown";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ethernet";
        return "unknown";
    }

    private String detectCurrentUnderlyingNetType() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return "unknown";
            Network active = lastPhysicalNetwork != null ? lastPhysicalNetwork : cm.getActiveNetwork();
            if (active == null) return "unknown";
            return classifyNetworkCaps(cm.getNetworkCapabilities(active));
        } catch (Exception ignored) {
            return "unknown";
        }
    }

    /**
     * Collects DNS server IPs from the active physical Wi-Fi/LTE network so the CGO_ENABLED=0
     * Go core can resolve outer hostnames (e.g. imap.yandex.ru) without /etc/resolv.conf.
     */
    public static JSONArray detectUnderlyingSystemDns(Context ctx) {
        JSONArray arr = new JSONArray();
        if (ctx == null) return arr;
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return arr;
            Network target = lastPhysicalNetwork;
            if (target == null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps == null || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        target = active;
                    }
                }
            }
            if (target == null) return arr;
            LinkProperties lp = cm.getLinkProperties(target);
            if (lp == null) return arr;
            List<InetAddress> servers = lp.getDnsServers();
            if (servers == null) return arr;
            for (InetAddress addr : servers) {
                if (addr == null || addr.isLoopbackAddress() || addr.isAnyLocalAddress()) continue;
                String ip = addr.getHostAddress();
                if (ip != null && !ip.isEmpty()) {
                    int pct = ip.indexOf('%');
                    if (pct > 0) ip = ip.substring(0, pct);
                    arr.put(ip);
                }
            }
        } catch (Exception ignored) {}
        return arr;
    }

    /**
     * M-16: Use registerNetworkCallback with NET_CAPABILITY_INTERNET + NET_CAPABILITY_NOT_VPN
     * so we strictly observe physical underlying Wi-Fi / cellular networks (never the VPN itself),
     * and reset activeNetworkHandle = 0 in onLost so recovery triggers handover cleanly.
     */
    private synchronized void registerDefaultNetworkMonitor(long myGen) {
        unregisterNetworkCallback();
        if (isStaleGen(myGen)) {
            return;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return;
            lifecycle.resetNetworkMonitor();
            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            netCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    if (network == null || isStaleGen(myGen)) return;
                    lastPhysicalNetwork = network;
                    long handle = network.getNetworkHandle();
                    String netType = "unknown";
                    try {
                        netType = classifyNetworkCaps(cm.getNetworkCapabilities(network));
                    } catch (Exception ignored) {}
                    VpnLifecycleController.NetworkTransition tr = lifecycle.onNetworkAvailable(myGen, handle, netType);
                    if (tr != null) {
                        notifyCoreNetworkChange(tr.reason, tr.netType);
                    }
                }

                @Override
                public void onLost(Network network) {
                    if (network != null && lifecycle.onNetworkLost(myGen, network.getNetworkHandle())) {
                        if (lastPhysicalNetwork != null && lastPhysicalNetwork.getNetworkHandle() == network.getNetworkHandle()) {
                            lastPhysicalNetwork = null;
                        }
                        Log.i(TAG, "Underlying network lost; reset activeNetworkHandle=0 and waiting for replacement");
                    }
                }
            };
            cm.registerNetworkCallback(req, netCallback);
        } catch (Exception e) {
            Log.w(TAG, "registerNetworkCallback warning: " + e.getMessage());
        }
    }

    private synchronized void unregisterNetworkCallback() {
        if (netCallback != null) {
            try {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                if (cm != null) cm.unregisterNetworkCallback(netCallback);
            } catch (Exception ignored) {}
            netCallback = null;
            lifecycle.resetNetworkMonitor();
        }
    }

    private void notifyCoreNetworkChange(String reason, String netType) {
        if (!lifecycle.isRunning()) return;
        Log.i(TAG, "Default network transition (" + reason + ", net=" + netType + ") -> triggering fast Helix handover");
        final String finalReason = reason != null ? reason : "";
        final String finalNet = netType != null ? netType : "unknown";
        new Thread(() -> {
            try {
                JSONObject body = new JSONObject();
                body.put("reason", finalReason);
                body.put("net_type", finalNet);
                JSONArray sysDns = detectUnderlyingSystemDns(getApplicationContext());
                if (sysDns.length() > 0) {
                    body.put("system_dns", sysDns);
                }
                AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/network-change", body, 2500);
            } catch (Exception ignored) {}
        }, "aether-net-handover").start();
    }

    // R2-CO-10: When a connect attempt is superseded by a newer ACTION_CONNECT queued on
    // lifecycleExec, preserve the live vpnInterface (tun0) so the newer connect replaces it
    // atomically without opening a 25-35s cleartext leak window (CL-10). Only tear down on
    // disconnect, revoke, or destroy.
    private void handleStaleConnect(long myGen, boolean mayCloseInterface) {
        if (lifecycle.isSupersededByConnect(myGen)) {
            return;
        }
        if (mayCloseInterface) {
            closeInterfaceOnly();
        }
        try {
            AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/stop", new JSONObject(), 2000);
        } catch (Exception ignored) {}
    }

    private void closeInterfaceOnly() {
        ParcelFileDescriptor toClose;
        synchronized (tunLock) {
            toClose = vpnInterface;
            vpnInterface = null;
        }
        if (toClose != null) {
            try { toClose.close(); } catch (Exception ignored) {}
        }
    }

    private void disconnectVpnSerialized(boolean preserveError, long myGen) {
        if (!lifecycle.finishDisconnect(myGen, preserveError)) {
            return;
        }
        syncStaticState();
        unregisterNetworkCallback();
        closeInterfaceOnly();
        AetherConfigStore.saveState(getApplicationContext(), false, false, "", "", lastError);
        try {
            AetherCoreBridge.httpJson(getApplicationContext(), "POST", "/api/stop", new JSONObject(), 3000);
        } catch (Exception ignored) {}
        AetherTileService.requestRefresh(this);
        if (!isStaleGen(myGen)) {
            mainHandler.post(() -> {
                if (!isStaleGen(myGen)) {
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            });
        }
    }

    @Override
    public void onRevoke() {
        final long myGen = lifecycle.onRevoke();
        syncStaticState();
        unregisterNetworkCallback();
        closeInterfaceOnly();
        lifecycleExec.execute(() -> disconnectVpnSerialized(true, myGen));
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        lifecycle.markDestroyed();
        syncStaticState();
        unregisterNetworkCallback();
        closeInterfaceOnly();
        CronetCarrier.stopBridgeServer();
        AetherCoreBridge.stopCoreProcess();
        lifecycleExec.shutdownNow();
        AetherTileService.requestRefresh(this);
        super.onDestroy();
    }
}
