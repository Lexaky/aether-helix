package com.aether.vpn;

import java.util.Locale;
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
     * CL-01 / CL-13: Identifies overly broad or catch-all direct_domains[] split-tunnel entries
     * (such as "*", ".", "0.0.0.0/0", "0.0.0.0/1", "::/0", "::/1", IPv4 prefix < /16, IPv6 prefix < /32)
     * that a malicious imported URI could use to silently bypass the VPN for all traffic.
     */
    public static boolean isBroadDirectDomainEntry(String raw) {
        if (raw == null) {
            return true;
        }
        String s = raw.trim().toLowerCase(Locale.US);
        if (s.isEmpty()) {
            return true;
        }
        if ("*".equals(s) || ".".equals(s) || "*.".equals(s) || "all".equals(s) || "any".equals(s)) {
            return true;
        }
        if (s.startsWith("*.")) {
            s = s.substring(2);
        } else if (s.startsWith(".")) {
            s = s.substring(1);
        }
        if (s.isEmpty() || "*".equals(s)) {
            return true;
        }
        int slash = s.indexOf('/');
        if (slash >= 0) {
            String ipPart = s.substring(0, slash).trim();
            String maskPart = s.substring(slash + 1).trim();
            if (ipPart.isEmpty() || maskPart.isEmpty()) {
                return true;
            }
            int prefix;
            try {
                prefix = Integer.parseInt(maskPart);
            } catch (NumberFormatException e) {
                return true;
            }
            boolean isV6 = ipPart.indexOf(':') >= 0;
            if (isV6) {
                return prefix < 32 || prefix > 128;
            }
            return prefix < 16 || prefix > 32;
        }
        return false;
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
}
