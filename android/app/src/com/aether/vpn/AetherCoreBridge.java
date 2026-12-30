package com.aether.vpn;

import android.content.Context;
import android.net.Credentials;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;
import android.system.Os;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * AUD-06 & AUD-23 hardened bridge between Android Java (:vpn & UI) and libaether_core.so:
 * - Zero TCP loopback ports for Control/Probe APIs!
 * - All sockets (aether_ctrl.sock, aether_tun.sock, aether_cronet.sock) and session token file
 *   live in getNoBackupFilesDir() with mode 0600.
 * - Mutual SO_PEERCRED (same UID) + per-session 256-bit AETHER_API_TOKEN (passed via env, never CLI).
 * - Only :vpn AetherVpnService spawns libaether_core.so (MainActivity never spawns a duplicate core).
 */
public final class AetherCoreBridge {
    private static final String TAG = "AetherCore";
    private static final String API_SOCK_NAME = "aether_ctrl.sock";
    private static final String TUN_SOCK_NAME = "aether_tun.sock";
    private static final String CRONET_SOCK_NAME = "aether_cronet.sock";
    private static final String TOKEN_FILE_NAME = "aether_api.token";
    private static final String NET_PROFILES_FILE_NAME = "aether_net_profiles.json";

    private static java.lang.Process coreProcess;
    private static volatile String cachedToken = "";

    private AetherCoreBridge() {}

    public static String getApiSockPath(Context ctx) {
        return new File(ctx.getNoBackupFilesDir(), API_SOCK_NAME).getAbsolutePath();
    }

    public static String getTunSockPath(Context ctx) {
        return new File(ctx.getNoBackupFilesDir(), TUN_SOCK_NAME).getAbsolutePath();
    }

    public static String getCronetSockPath(Context ctx) {
        return new File(ctx.getNoBackupFilesDir(), CRONET_SOCK_NAME).getAbsolutePath();
    }

    public static String getNetProfilesPath(Context ctx) {
        return new File(ctx.getNoBackupFilesDir(), NET_PROFILES_FILE_NAME).getAbsolutePath();
    }

    /**
     * Stage-3 R0 field telemetry directory: prefers app-specific external files dir
     * (/sdcard/Android/data/com.aether.vpn/files/telemetry — zero runtime permissions needed,
     * directly pullable via `adb pull`), falling back to internal no-backup dir if unmounted.
     */
    public static String getTelemetryDirPath(Context ctx) {
        try {
            File ext = ctx.getExternalFilesDir("telemetry");
            if (ext != null) {
                if (!ext.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    ext.mkdirs();
                }
                if (ext.exists() && ext.isDirectory()) {
                    return ext.getAbsolutePath();
                }
            }
        } catch (Throwable ignored) {}
        File fallback = new File(ctx.getNoBackupFilesDir(), "telemetry");
        if (!fallback.exists()) {
            //noinspection ResultOfMethodCallIgnored
            fallback.mkdirs();
        }
        return fallback.getAbsolutePath();
    }

    private static File getTokenFile(Context ctx) {
        return new File(ctx.getNoBackupFilesDir(), TOKEN_FILE_NAME);
    }

    private static String generateSessionToken() {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : raw) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static void writeSessionToken(Context ctx, String token) throws IOException {
        File target = getTokenFile(ctx);
        File parent = target.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File tmp = File.createTempFile(TOKEN_FILE_NAME + ".", ".tmp", parent);
        try {
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(token.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            try { Os.chmod(tmp.getAbsolutePath(), 0600); } catch (Throwable ignored) {}
            if (!tmp.renameTo(target)) {
                try (FileOutputStream fos = new FileOutputStream(target)) {
                    fos.write(token.getBytes(StandardCharsets.UTF_8));
                    fos.getFD().sync();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            try { Os.chmod(target.getAbsolutePath(), 0600); } catch (Throwable ignored) {}
            cachedToken = token;
        } catch (IOException e) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw e;
        }
    }

    // CODE-P2-11: Always read the 64-byte token file directly (page-cache microsecond read)
    // instead of relying on 1-second-granularity File.lastModified() caching across processes.
    public static String loadSessionToken(Context ctx) {
        File f = getTokenFile(ctx);
        if (!f.exists()) return cachedToken;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[128];
            int n = fis.read(buf);
            if (n > 0) {
                String tok = new String(buf, 0, n, StandardCharsets.UTF_8).trim();
                if (!tok.isEmpty()) {
                    cachedToken = tok;
                    return tok;
                }
            }
        } catch (Exception ignored) {}
        return cachedToken;
    }

    public static void invalidateTokenCache() {
        cachedToken = "";
    }

    private static void verifySameUidPeer(LocalSocket ls) throws IOException {
        Credentials creds = ls.getPeerCredentials();
        if (creds == null || creds.getUid() != Process.myUid()) {
            throw new SecurityException("Unauthorized Unix socket peer UID");
        }
    }

    /**
     * Spawns libaether_core.so inside the persistent :vpn process ONLY.
     */
    public static synchronized boolean ensureCoreRunning(Context ctx) {
        if (isApiAlive(ctx)) {
            String tok = loadSessionToken(ctx);
            if (!tok.isEmpty() && CronetCarrier.isNativeCronetAvailable()) {
                CronetCarrier.ensureBridgeRunning(ctx, getCronetSockPath(ctx), tok);
            }
            return true;
        }
        stopCoreProcess();
        try {
            String token = generateSessionToken();
            writeSessionToken(ctx, token);

            String apiSock = getApiSockPath(ctx);
            String tunSock = getTunSockPath(ctx);
            String cronetSock = getCronetSockPath(ctx);

            // Start native Android 14+ Cronet bridge inside :vpn before core connects.
            if (CronetCarrier.isNativeCronetAvailable()) {
                CronetCarrier.ensureBridgeRunning(ctx, cronetSock, token);
            }

            String bin = new File(ctx.getApplicationInfo().nativeLibraryDir, "libaether_core.so").getAbsolutePath();
            ProcessBuilder pb = new ProcessBuilder(
                    bin,
                    "-api-sock", apiSock,
                    "-tun-sock", tunSock,
                    "-cronet-sock", cronetSock,
                    "-net-profiles", getNetProfilesPath(ctx)
            );
            pb.environment().put("AETHER_API_TOKEN", token);
            pb.environment().put("GOMEMLIMIT", "48MiB");
            pb.environment().put("GOGC", "100");
            pb.environment().put("GODEBUG", "multipathtcp=0");
            pb.redirectErrorStream(true);
            coreProcess = pb.start();

            final java.lang.Process p = coreProcess;
            Thread logThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        Log.d(TAG, line);
                    }
                } catch (Exception ignored) {}
            }, "aether-core-log");
            logThread.setDaemon(true);
            logThread.start();

            for (int i = 0; i < 35; i++) {
                if (isApiAlive(ctx)) return true;
                Thread.sleep(100);
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to start libaether_core.so", e);
        }
        return false;
    }

    public static synchronized void stopCoreProcess() {
        if (coreProcess != null) {
            try {
                coreProcess.destroy();
            } catch (Exception ignored) {}
            coreProcess = null;
        }
    }

    public static boolean isApiAlive(Context ctx) {
        try {
            httpJson(ctx, "GET", "/api/status", null, 500);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean waitForApi(Context ctx, int timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (isApiAlive(ctx)) return true;
            try { Thread.sleep(100); } catch (InterruptedException ignored) { break; }
        }
        return isApiAlive(ctx);
    }

    public static boolean sendTunFd(Context ctx, FileDescriptor fd) {
        String sockPath = getTunSockPath(ctx);
        for (int attempt = 0; attempt < 10; attempt++) {
            String token = loadSessionToken(ctx);
            if (token == null || token.isEmpty()) {
                Log.w(TAG, "sendTunFd attempt " + attempt + " skipped: session API token unavailable");
                try { Thread.sleep(150); } catch (InterruptedException ignored) {}
                continue;
            }
            try (LocalSocket ls = new LocalSocket(LocalSocket.SOCKET_STREAM)) {
                ls.connect(new LocalSocketAddress(sockPath, LocalSocketAddress.Namespace.FILESYSTEM));
                ls.setSoTimeout(3000);
                verifySameUidPeer(ls);
                ls.setFileDescriptorsForSend(new FileDescriptor[]{fd});
                // CL-15: Authenticate SCM_RIGHTS FD attachment with per-session AETHER_API_TOKEN.
                OutputStream os = ls.getOutputStream();
                os.write(token.getBytes(StandardCharsets.UTF_8));
                os.flush();
                int ack = ls.getInputStream().read();
                if (ack == 1) {
                    return true;
                }
                invalidateTokenCache();
            } catch (Exception e) {
                Log.w(TAG, "sendTunFd attempt " + attempt + " failed: " + e.getMessage());
                try { Thread.sleep(150); } catch (InterruptedException ignored) {}
            }
        }
        return false;
    }

    private static final class HttpStatusException extends IOException {
        private static final long serialVersionUID = 1L;
        final int statusCode;

        HttpStatusException(int statusCode, String body) {
            super("HTTP " + statusCode + ": " + body);
            this.statusCode = statusCode;
        }
    }

    /**
     * Executes an authenticated HTTP/1.1 JSON call over the private Unix Domain Socket
     * (chmod 0600, mutual SO_PEERCRED UID verification + X-Aether-Token header).
     * Automatically reloads the session token and retries once on HTTP 401 (CODE-P2-11).
     */
    public static JSONObject httpJson(Context ctx, String method, String path, JSONObject body, int timeoutMs) throws Exception {
        String token = loadSessionToken(ctx);
        if (token == null || token.isEmpty()) {
            throw new IOException("Session API token unavailable");
        }
        try {
            return httpJsonWithToken(ctx, method, path, body, timeoutMs, token);
        } catch (HttpStatusException e) {
            if (e.statusCode == 401) {
                invalidateTokenCache();
                String refreshed = loadSessionToken(ctx);
                if (refreshed != null && !refreshed.isEmpty() && !refreshed.equals(token)) {
                    return httpJsonWithToken(ctx, method, path, body, timeoutMs, refreshed);
                }
            }
            throw e;
        }
    }

    private static JSONObject httpJsonWithToken(Context ctx, String method, String path, JSONObject body, int timeoutMs, String token) throws Exception {
        String sockPath = getApiSockPath(ctx);
        byte[] bodyBytes = body != null ? body.toString().getBytes(StandardCharsets.UTF_8) : new byte[0];

        try (LocalSocket ls = new LocalSocket(LocalSocket.SOCKET_STREAM)) {
            ls.connect(new LocalSocketAddress(sockPath, LocalSocketAddress.Namespace.FILESYSTEM));
            ls.setSoTimeout(Math.max(timeoutMs, 400));
            verifySameUidPeer(ls);

            StringBuilder req = new StringBuilder(256);
            req.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
            req.append("Host: localhost\r\n");
            req.append("Connection: close\r\n");
            req.append("X-Aether-Token: ").append(token).append("\r\n");
            if (body != null) {
                req.append("Content-Type: application/json\r\n");
                req.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
            }
            req.append("\r\n");

            OutputStream os = ls.getOutputStream();
            os.write(req.toString().getBytes(StandardCharsets.US_ASCII));
            if (bodyBytes.length > 0) {
                os.write(bodyBytes);
            }
            os.flush();

            BufferedInputStream bis = new BufferedInputStream(ls.getInputStream(), 8192);
            String statusLine = readAsciiLine(bis);
            if (statusLine == null || !statusLine.startsWith("HTTP/")) {
                throw new IOException("Invalid HTTP response over Unix socket");
            }
            String[] parts = statusLine.split(" ");
            int code = parts.length >= 2 ? Integer.parseInt(parts[1].trim()) : 500;

            boolean chunked = false;
            int contentLength = -1;
            String hdr;
            while ((hdr = readAsciiLine(bis)) != null && !hdr.isEmpty()) {
                int colon = hdr.indexOf(':');
                if (colon <= 0) continue;
                String name = hdr.substring(0, colon).trim().toLowerCase(Locale.US);
                String val = hdr.substring(colon + 1).trim();
                if ("transfer-encoding".equals(name) && val.toLowerCase(Locale.US).contains("chunked")) {
                    chunked = true;
                } else if ("content-length".equals(name)) {
                    try { contentLength = Integer.parseInt(val); } catch (NumberFormatException ignored) {}
                }
            }

            byte[] respBytes = chunked ? readChunkedBody(bis) : readPlainBody(bis, contentLength);
            String respText = new String(respBytes, StandardCharsets.UTF_8).trim();
            if (code < 200 || code >= 300) {
                throw new HttpStatusException(code, respText);
            }
            return respText.isEmpty() ? new JSONObject() : new JSONObject(respText);
        }
    }

    private static String readAsciiLine(InputStream is) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        int prev = -1;
        while (true) {
            int b = is.read();
            if (b == -1) {
                if (out.size() == 0) return null;
                break;
            }
            if (b == '\n') {
                break;
            }
            if (prev == '\r') {
                out.write('\r');
            }
            if (b != '\r') {
                out.write(b);
            }
            prev = b;
        }
        return out.toString("US-ASCII");
    }

    private static byte[] readPlainBody(InputStream is, int contentLength) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(contentLength > 0 ? contentLength : 4096);
        byte[] buf = new byte[4096];
        if (contentLength >= 0) {
            int rem = contentLength;
            while (rem > 0) {
                int n = is.read(buf, 0, Math.min(buf.length, rem));
                if (n < 0) break;
                out.write(buf, 0, n);
                rem -= n;
            }
        } else {
            int n;
            while ((n = is.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static byte[] readChunkedBody(InputStream is) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[4096];
        while (true) {
            String sizeLine = readAsciiLine(is);
            if (sizeLine == null) break;
            int semi = sizeLine.indexOf(';');
            if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
            sizeLine = sizeLine.trim();
            if (sizeLine.isEmpty()) continue;
            int chunkSize = Integer.parseInt(sizeLine, 16);
            if (chunkSize == 0) {
                break;
            }
            int rem = chunkSize;
            while (rem > 0) {
                int n = is.read(buf, 0, Math.min(buf.length, rem));
                if (n < 0) throw new IOException("Unexpected EOF in chunked body");
                out.write(buf, 0, n);
                rem -= n;
            }
            readAsciiLine(is); // consume trailing CRLF after chunk
        }
        return out.toByteArray();
    }
}
