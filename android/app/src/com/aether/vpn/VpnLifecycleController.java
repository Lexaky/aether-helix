package com.aether.vpn;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Pure-Java (zero Android framework dependency) lifecycle state controller for AetherVpnService.
 * Owns monotonic session generation checks, connect/disconnect/revoke state transitions,
 * debounced physical network handover gating, and aether:// deep-link/QR URI extraction so
 * production VPN lifecycle invariants run directly in JVM unit tests in CI (IMPROVEMENT_PLAN_V2 §E4).
 */
public final class VpnLifecycleController {
    public static final long NETWORK_NOTIFY_DEBOUNCE_MS = 750L;
    public static final String REVOKE_ERROR_RU = "Разрешение VPN отозвано системой";

    public static final class NetworkTransition {
        public final String reason;
        public final String netType;

        public NetworkTransition(String reason, String netType) {
            this.reason = reason != null ? reason : "";
            this.netType = (netType != null && !netType.isEmpty()) ? netType : "unknown";
        }
    }

    private final LongSupplier clockMs;
    private final AtomicLong sessionGen = new AtomicLong(0L);
    private final AtomicBoolean destroyed = new AtomicBoolean(false);

    private volatile boolean connecting = false;
    private volatile boolean running = false;
    private volatile String activeCarrier = "";
    private volatile String activeHost = "";
    private volatile String lastError = "";

    private final Object netLock = new Object();
    private long activeNetworkHandle = 0L;
    private boolean initialNetworkSeen = false;
    private long lastNetworkNotifyMs = 0L;

    public VpnLifecycleController() {
        this(System::currentTimeMillis);
    }

    public VpnLifecycleController(LongSupplier clockMs) {
        this.clockMs = clockMs != null ? clockMs : System::currentTimeMillis;
    }

    public long currentSessionGen() {
        return sessionGen.get();
    }

    public long nextSessionGen() {
        return sessionGen.incrementAndGet();
    }

    public boolean isDestroyed() {
        return destroyed.get();
    }

    public boolean isStale(long gen) {
        return destroyed.get() || sessionGen.get() != gen;
    }

    /**
     * R2-CO-10: Returns true when generation {@code gen} was superseded by a newer in-flight
     * ACTION_CONNECT (rather than disconnect, revoke, or destroy) so the live TUN interface must
     * stay open for atomic replacement (CL-10).
     */
    public boolean isSupersededByConnect(long gen) {
        return !destroyed.get() && sessionGen.get() != gen && connecting;
    }

    public boolean isConnecting() {
        return connecting;
    }

    public boolean isRunning() {
        return running;
    }

    public String getActiveCarrier() {
        return activeCarrier;
    }

    public String getActiveHost() {
        return activeHost;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String err) {
        this.lastError = err != null ? err : "";
    }

    public long beginConnect() {
        long gen = sessionGen.incrementAndGet();
        connecting = true;
        lastError = "";
        return gen;
    }

    public boolean markConnected(long gen, String carrier, String host) {
        if (isStale(gen)) {
            return false;
        }
        connecting = false;
        running = true;
        activeCarrier = carrier != null ? carrier : "";
        activeHost = host != null ? host : "";
        lastError = "";
        return true;
    }

    public boolean markConnectFailed(long gen, String error) {
        if (isStale(gen)) {
            return false;
        }
        connecting = false;
        running = false;
        activeCarrier = "";
        activeHost = "";
        lastError = error != null ? error : "";
        resetNetworkMonitor();
        return true;
    }

    public void finishConnectAttempt(long gen) {
        if (sessionGen.get() == gen) {
            connecting = false;
        }
    }

    public long beginDisconnect(boolean preserveError, String overrideError) {
        long gen = sessionGen.incrementAndGet();
        connecting = false;
        running = false;
        activeCarrier = "";
        activeHost = "";
        if (overrideError != null && !overrideError.isEmpty()) {
            lastError = overrideError;
        } else if (!preserveError) {
            lastError = "";
        }
        resetNetworkMonitor();
        return gen;
    }

    public boolean finishDisconnect(long gen, boolean preserveError) {
        if (isStale(gen)) {
            return false;
        }
        connecting = false;
        running = false;
        activeCarrier = "";
        activeHost = "";
        if (!preserveError) {
            lastError = "";
        }
        resetNetworkMonitor();
        return true;
    }

    public long onRevoke() {
        return beginDisconnect(true, REVOKE_ERROR_RU);
    }

    public void markDestroyed() {
        destroyed.set(true);
        sessionGen.incrementAndGet();
        connecting = false;
        running = false;
        activeCarrier = "";
        activeHost = "";
        resetNetworkMonitor();
    }

    public void resetNetworkMonitor() {
        synchronized (netLock) {
            activeNetworkHandle = 0L;
            initialNetworkSeen = false;
        }
    }

    public long getActiveNetworkHandle() {
        synchronized (netLock) {
            return activeNetworkHandle;
        }
    }

    /**
     * Evaluates an underlying physical network availability callback.
     * - Suppresses the initial network seen immediately after VPN start (no spurious handover).
     * - Emits "underlying-network-restored" after a prior onLost reset.
     * - Emits "underlying-network-switched" when the active handle changes (e.g. Wi-Fi <-> LTE).
     * - Enforces NETWORK_NOTIFY_DEBOUNCE_MS debounce and requires an active, non-stale VPN session.
     */
    public NetworkTransition onNetworkAvailable(long gen, long handle, String netType) {
        if (handle == 0L || isStale(gen)) {
            return null;
        }
        synchronized (netLock) {
            if (isStale(gen)) {
                return null;
            }
            long prev = activeNetworkHandle;
            activeNetworkHandle = handle;
            if (prev == 0L) {
                if (!initialNetworkSeen) {
                    initialNetworkSeen = true;
                    return null;
                }
                return maybeEmitLocked("underlying-network-restored", netType);
            }
            if (handle != prev) {
                return maybeEmitLocked("underlying-network-switched", netType);
            }
            return null;
        }
    }

    /**
     * Clears activeNetworkHandle only when the lost network matches the currently tracked handle.
     */
    public boolean onNetworkLost(long gen, long handle) {
        if (handle == 0L || isStale(gen)) {
            return false;
        }
        synchronized (netLock) {
            if (isStale(gen)) {
                return false;
            }
            if (handle == activeNetworkHandle) {
                activeNetworkHandle = 0L;
                return true;
            }
            return false;
        }
    }

    private NetworkTransition maybeEmitLocked(String reason, String netType) {
        if (!running || destroyed.get()) {
            return null;
        }
        long now = clockMs.getAsLong();
        if (lastNetworkNotifyMs > 0L && (now - lastNetworkNotifyMs) < NETWORK_NOTIFY_DEBOUNCE_MS) {
            return null;
        }
        lastNetworkNotifyMs = now;
        return new NetworkTransition(reason, netType);
    }

    /**
     * Determines whether the UI should remain in the "connecting" state across 2s status polls
     * (prevents MainActivity from flipping the button back to "Connect" during a 7-25s dial).
     */
    public static boolean isUiConnecting(
            boolean coreRunning,
            boolean storeWantConnected,
            boolean storeRunning,
            long storeUpdatedMs,
            long localConnectReqMs,
            long nowMs
    ) {
        if (coreRunning) {
            return false;
        }
        if (localConnectReqMs > 0L && nowMs >= localConnectReqMs && (nowMs - localConnectReqMs) < 40_000L) {
            // If :vpn has already persisted a terminal failure/disconnect after our click, stop showing connecting.
            if (storeUpdatedMs >= localConnectReqMs && !storeWantConnected && !storeRunning) {
                return false;
            }
            return true;
        }
        return storeWantConnected && !storeRunning && storeUpdatedMs > 0L
                && nowMs >= storeUpdatedMs && (nowMs - storeUpdatedMs) < 45_000L;
    }

    /**
     * Extracts a clean aether:// or aether-pool:// URI from a deep link, QR payload, or shared text.
     */
    public static String extractAetherUri(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.US);
        int idx = lower.indexOf("aether-pool://");
        int alt = lower.indexOf("aether://");
        if (idx < 0 || (alt >= 0 && alt < idx)) {
            idx = alt;
        }
        if (idx < 0) {
            return null;
        }
        String candidate = trimmed.substring(idx);
        int end = candidate.length();
        for (int i = 0; i < candidate.length(); i++) {
            char ch = candidate.charAt(i);
            if (Character.isWhitespace(ch)) {
                end = i;
                break;
            }
        }
        candidate = candidate.substring(0, end);
        while (!candidate.isEmpty()) {
            char last = candidate.charAt(candidate.length() - 1);
            if (last == '"' || last == '\'' || last == '>' || last == ')' || last == ',' || last == ';') {
                candidate = candidate.substring(0, candidate.length() - 1);
            } else {
                break;
            }
        }
        String lc = candidate.toLowerCase(Locale.US);
        if ((lc.startsWith("aether://") && candidate.length() > "aether://".length())
                || (lc.startsWith("aether-pool://") && candidate.length() > "aether-pool://".length())) {
            return candidate;
        }
        return null;
    }

    /**
     * CL-01 / CL-13 / R2-CO-12: Identifies overly broad, catch-all, or malformed direct_domains[]
     * split-tunnel entries aligned 1:1 with core.ValidateDirectDomainRule:
     * rejects empty, ".", "*", "*.", wildcards, bare single-label TLDs ("com", "ru"),
     * whitespace, "..", unspecified IPs ("0.0.0.0", "::", "::ffff:0.0.0.0"),
     * IPv4 CIDRs < /16, IPv4-mapped IPv6 CIDRs < /112 (e.g. "::ffff:0.0.0.0/96"),
     * and IPv6 CIDRs < /32, while handling "domain:" and "full:" prefixes consistently.
     */
    public static boolean isBroadDirectDomainEntry(String raw) {
        if (raw == null) {
            return true;
        }
        String s = raw.trim().toLowerCase(Locale.US);
        if (s.isEmpty()) {
            return true;
        }
        if (s.startsWith("domain:")) {
            s = s.substring(7);
        }
        if (s.startsWith("full:")) {
            s = s.substring(5);
        }
        s = s.trim();
        if (s.isEmpty() || ".".equals(s) || "*".equals(s) || "*.".equals(s)) {
            return true;
        }
        if (s.startsWith("*.")) {
            s = s.substring(2);
        }
        if (s.indexOf('*') >= 0) {
            return true;
        }
        while (s.startsWith(".")) {
            s = s.substring(1);
        }
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        if (s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                return true;
            }
        }

        int slash = s.indexOf('/');
        if (slash >= 0) {
            if (s.indexOf('/', slash + 1) >= 0) {
                return true;
            }
            String ipPart = s.substring(0, slash);
            String maskPart = s.substring(slash + 1);
            if (ipPart.isEmpty() || maskPart.isEmpty() || maskPart.length() > 3) {
                return true;
            }
            for (int i = 0; i < maskPart.length(); i++) {
                char ch = maskPart.charAt(i);
                if (ch < '0' || ch > '9') {
                    return true;
                }
            }
            int prefix;
            try {
                prefix = Integer.parseInt(maskPart);
            } catch (NumberFormatException e) {
                return true;
            }
            byte[] v4 = parseIpv4Literal(ipPart);
            if (v4 != null) {
                return prefix < 16 || prefix > 32;
            }
            byte[] v6 = parseIpv6Literal(ipPart);
            if (v6 != null) {
                if (prefix < 0 || prefix > 128) {
                    return true;
                }
                if (isIpv4MappedIpv6(v6)) {
                    return (prefix - 96) < 16;
                }
                return prefix < 32;
            }
            return true;
        }

        byte[] v4 = parseIpv4Literal(s);
        if (v4 != null) {
            return isAllZeroBytes(v4);
        }
        String ipNoZone = s;
        int pct = s.indexOf('%');
        if (pct >= 0) {
            ipNoZone = s.substring(0, pct);
        }
        byte[] v6 = parseIpv6Literal(ipNoZone);
        if (v6 != null) {
            if (isAllZeroBytes(v6)) {
                return true;
            }
            if (isIpv4MappedIpv6(v6)) {
                return v6[12] == 0 && v6[13] == 0 && v6[14] == 0 && v6[15] == 0;
            }
            return false;
        }
        if (s.indexOf(':') >= 0) {
            return true;
        }
        // Reject single-label bare TLDs (e.g. "com", "org", "ru") and empty labels ("..").
        if (s.indexOf('.') < 0 || s.contains("..")) {
            return true;
        }
        return false;
    }

    private static boolean isAllZeroBytes(byte[] b) {
        for (byte x : b) {
            if (x != 0) return false;
        }
        return true;
    }

    private static boolean isIpv4MappedIpv6(byte[] v6) {
        if (v6 == null || v6.length != 16) return false;
        for (int i = 0; i < 10; i++) {
            if (v6[i] != 0) return false;
        }
        return (v6[10] & 0xFF) == 0xFF && (v6[11] & 0xFF) == 0xFF;
    }

    private static byte[] parseIpv4Literal(String s) {
        if (s == null || s.isEmpty()) return null;
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) return null;
            if (p.length() > 1 && p.charAt(0) == '0') return null;
            int val = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') return null;
                val = val * 10 + (c - '0');
            }
            if (val > 255) return null;
            out[i] = (byte) val;
        }
        return out;
    }

    private static byte[] parseIpv6Literal(String s) {
        if (s == null || s.isEmpty() || s.indexOf(':') < 0) return null;
        String work = s;
        int lastColon = work.lastIndexOf(':');
        if (lastColon >= 0 && work.indexOf('.', lastColon + 1) >= 0) {
            byte[] v4 = parseIpv4Literal(work.substring(lastColon + 1));
            if (v4 == null) return null;
            int hi = ((v4[0] & 0xFF) << 8) | (v4[1] & 0xFF);
            int lo = ((v4[2] & 0xFF) << 8) | (v4[3] & 0xFF);
            work = work.substring(0, lastColon + 1) + Integer.toHexString(hi) + ":" + Integer.toHexString(lo);
        }
        int dbl = work.indexOf("::");
        String[] leftParts;
        String[] rightParts;
        if (dbl >= 0) {
            if (work.indexOf("::", dbl + 2) >= 0) return null;
            String left = work.substring(0, dbl);
            String right = work.substring(dbl + 2);
            leftParts = left.isEmpty() ? new String[0] : left.split(":", -1);
            rightParts = right.isEmpty() ? new String[0] : right.split(":", -1);
            if (leftParts.length + rightParts.length >= 8) return null;
        } else {
            leftParts = work.split(":", -1);
            if (leftParts.length != 8) return null;
            rightParts = new String[0];
        }
        byte[] out = new byte[16];
        int idx = 0;
        for (String g : leftParts) {
            int val = parseHex16(g);
            if (val < 0) return null;
            out[idx++] = (byte) (val >>> 8);
            out[idx++] = (byte) (val & 0xFF);
        }
        int zeros = 8 - leftParts.length - rightParts.length;
        idx += zeros * 2;
        for (String g : rightParts) {
            int val = parseHex16(g);
            if (val < 0) return null;
            out[idx++] = (byte) (val >>> 8);
            out[idx++] = (byte) (val & 0xFF);
        }
        return out;
    }

    private static int parseHex16(String g) {
        if (g == null || g.isEmpty() || g.length() > 4) return -1;
        int val = 0;
        for (int i = 0; i < g.length(); i++) {
            char c = g.charAt(i);
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return -1;
            val = (val << 4) | d;
        }
        return val;
    }

    public static boolean isSafeDirectDomainEntry(String raw) {
        return !isBroadDirectDomainEntry(raw);
    }

    /**
     * CL-01: Returns true when an external URI import modifies mail_imap_addr or mail_provider
     * or switches the carrier to "mail" so saved IMAP credentials (etMailUser / etMailPass)
     * MUST be cleared rather than silently reused against an attacker-controlled IMAP server.
     */
    public static boolean shouldClearMailCredentialsOnExternalImport(
            String prevCarrier,
            String prevProvider,
            String prevImapAddr,
            String newCarrier,
            boolean hasNewProvider,
            String newProvider,
            boolean hasNewImapAddr,
            String newImapAddr
    ) {
        String pCar = prevCarrier != null ? prevCarrier.trim().toLowerCase(Locale.US) : "";
        String nCar = newCarrier != null ? newCarrier.trim().toLowerCase(Locale.US) : "";
        if ("mail".equals(nCar) && !"mail".equals(pCar)) {
            return true;
        }
        if (hasNewProvider) {
            String pProv = prevProvider != null ? prevProvider.trim().toLowerCase(Locale.US) : "";
            String nProv = newProvider != null ? newProvider.trim().toLowerCase(Locale.US) : "";
            if (!nProv.isEmpty() && !nProv.equals(pProv)) {
                return true;
            }
        }
        if (hasNewImapAddr) {
            String pAddr = prevImapAddr != null ? prevImapAddr.trim().toLowerCase(Locale.US) : "";
            String nAddr = newImapAddr != null ? newImapAddr.trim().toLowerCase(Locale.US) : "";
            if (!nAddr.isEmpty() && !nAddr.equals(pAddr)) {
                return true;
            }
        }
        return false;
    }

    public static final String APP_FILTER_BLACKLIST = "blacklist";
    public static final String APP_FILTER_WHITELIST = "whitelist";
    public static final int MAX_APP_FILTER_PACKAGES = 2048;

    public static final class AppFilterPlan {
        public final boolean useAllowedList;
        public final List<String> packages;
        public final String error;

        public AppFilterPlan(boolean useAllowedList, List<String> packages, String error) {
            this.useAllowedList = useAllowedList;
            this.packages = packages != null ? Collections.unmodifiableList(packages) : Collections.emptyList();
            this.error = error;
        }
    }

    public static String normalizeAppFilterMode(String raw) {
        if (raw == null) {
            return APP_FILTER_BLACKLIST;
        }
        String s = raw.trim().toLowerCase(Locale.US);
        if (APP_FILTER_WHITELIST.equals(s) || "allow".equals(s) || "only".equals(s)) {
            return APP_FILTER_WHITELIST;
        }
        return APP_FILTER_BLACKLIST;
    }

    public static boolean isValidPackageName(String raw) {
        if (raw == null) {
            return false;
        }
        String s = raw.trim();
        if (s.length() < 3 || s.length() > 255) {
            return false;
        }
        if (s.charAt(0) == '.' || s.charAt(s.length() - 1) == '.' || s.indexOf('.') < 0 || s.contains("..")) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * Resolves Android VpnService.Builder per-app routing into a strictly mutually exclusive plan:
     * either ONLY addAllowedApplication() (useAllowedList=true) OR ONLY addDisallowedApplication()
     * (useAllowedList=false), preventing Android's UnsupportedOperationException and guaranteeing:
     *  - selfPackage NEVER enters addAllowedApplication (no TUN routing loop)
     *  - strictMode=true disables ALL per-app & built-in bypasses (R2-CO-03)
     *  - empty whitelist fails closed with a clear error message.
     */
    public static AppFilterPlan resolveAppFilterPlan(
            String mode,
            Collection<String> userPackages,
            String selfPackage,
            boolean splitTunnel,
            boolean strictMode,
            String[] builtinBypassPackages
    ) {
        String self = selfPackage != null ? selfPackage.trim() : "";
        if (strictMode) {
            List<String> onlySelf = new ArrayList<>(1);
            if (isValidPackageName(self)) {
                onlySelf.add(self);
            }
            return new AppFilterPlan(false, onlySelf, null);
        }

        String normMode = normalizeAppFilterMode(mode);
        if (APP_FILTER_WHITELIST.equals(normMode)) {
            Set<String> allowed = new LinkedHashSet<>();
            if (userPackages != null) {
                for (String raw : userPackages) {
                    if (allowed.size() >= MAX_APP_FILTER_PACKAGES) {
                        break;
                    }
                    if (!isValidPackageName(raw)) {
                        continue;
                    }
                    String pkg = raw.trim();
                    if (!self.isEmpty() && self.equals(pkg)) {
                        continue; // Never route our own outer VPN daemon through tun0!
                    }
                    allowed.add(pkg);
                }
            }
            if (allowed.isEmpty()) {
                return new AppFilterPlan(
                        true,
                        Collections.emptyList(),
                        "Режим Whitelist: выберите хотя бы одно приложение на вкладке «Приложения»"
                );
            }
            return new AppFilterPlan(true, new ArrayList<>(allowed), null);
        }

        Set<String> disallowed = new LinkedHashSet<>();
        if (isValidPackageName(self)) {
            disallowed.add(self);
        }
        if (splitTunnel && builtinBypassPackages != null) {
            for (String raw : builtinBypassPackages) {
                if (isValidPackageName(raw)) {
                    disallowed.add(raw.trim());
                }
            }
        }
        if (userPackages != null) {
            for (String raw : userPackages) {
                if (disallowed.size() >= MAX_APP_FILTER_PACKAGES + 64) {
                    break;
                }
                if (isValidPackageName(raw)) {
                    disallowed.add(raw.trim());
                }
            }
        }
        return new AppFilterPlan(false, new ArrayList<>(disallowed), null);
    }
}
