package com.aether.vpn;

import android.content.Context;
import android.net.Credentials;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.http.BidirectionalStream;
import android.net.http.HeaderBlock;
import android.net.http.HttpEngine;
import android.net.http.HttpException;
import android.net.http.UrlResponseInfo;
import android.os.Build;
import android.os.Process;
import android.system.Os;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Live Android 14+ Native Chromium Network Stack Carrier (android.net.http.HttpEngine / Cronet).
 * Runs EXCLUSIVELY inside the persistent :vpn process (never initialized in MainActivity UI!).
 *
 * Bridges authenticated full-duplex HTTP/2 BidirectionalStream tunnels (`/wt/v6`) with
 * X-Aether-Protocol + mandatory X-Aether-WT-Nonce + strict HTTP 200 status verification
 * over a private chmod-0600 Unix Domain Socket (SO_PEERCRED + AETHER_API_TOKEN) to libaether_core.so.
 */
public final class CronetCarrier {
    private static final String TAG = "AetherCronetN7";
    private static final String PROTOCOL_WEBTRANS = "webtransport-h2";

    private static volatile HttpEngine sharedEngine;
    private static volatile ExecutorService sharedExec;
    private static LocalServerSocket bridgeServer;
    private static LocalSocket bridgeBindSock;
    private static Thread bridgeAcceptThread;
    private static volatile String bridgeSockPath = "";
    private static volatile String bridgeToken = "";
    private static volatile boolean bridgeRunning = false;

    private CronetCarrier() {}

    public static boolean isNativeCronetAvailable() {
        return Build.VERSION.SDK_INT >= 34;
    }

    private static synchronized ExecutorService getExecutor() {
        if (sharedExec == null || sharedExec.isShutdown()) {
            sharedExec = Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "aether-cronet-io");
                t.setDaemon(true);
                return t;
            });
        }
        return sharedExec;
    }

    public static synchronized HttpEngine getEngine(Context ctx) {
        if (!isNativeCronetAvailable()) {
            return null;
        }
        if (sharedEngine == null) {
            try {
                sharedEngine = new HttpEngine.Builder(ctx.getApplicationContext())
                        .setEnableHttp2(true)
                        .setEnableQuic(false) // H2 over TLS 1.3 matches /wt/v6 TCP carrier cleanly under QUIC blocks
                        .build();
                Log.i(TAG, "Native Chromium HttpEngine (Cronet) initialized in :vpn: " + HttpEngine.getVersionString());
            } catch (Throwable t) {
                Log.w(TAG, "HttpEngine init unavailable: " + t.getMessage());
                return null;
            }
        }
        return sharedEngine;
    }

    public static synchronized void ensureBridgeRunning(Context ctx, String sockPath, String sessionToken) {
        if (!isNativeCronetAvailable() || sockPath == null || sockPath.isEmpty() || sessionToken == null || sessionToken.isEmpty()) {
            return;
        }
        if (bridgeRunning && sockPath.equals(bridgeSockPath)) {
            bridgeToken = sessionToken;
            return;
        }
        stopBridgeServer();

        HttpEngine engine = getEngine(ctx);
        if (engine == null) {
            return;
        }

        try {
            File sf = new File(sockPath);
            if (sf.exists()) {
                //noinspection ResultOfMethodCallIgnored
                sf.delete();
            }
            LocalSocket bindSock = new LocalSocket(LocalSocket.SOCKET_STREAM);
            bindSock.bind(new LocalSocketAddress(sockPath, LocalSocketAddress.Namespace.FILESYSTEM));
            try { Os.chmod(sockPath, 0600); } catch (Throwable ignored) {}
            LocalServerSocket server = new LocalServerSocket(bindSock.getFileDescriptor());

            bridgeBindSock = bindSock;
            bridgeServer = server;
            bridgeSockPath = sockPath;
            bridgeToken = sessionToken;
            bridgeRunning = true;

            final Context appCtx = ctx.getApplicationContext();
            bridgeAcceptThread = new Thread(() -> acceptLoop(appCtx, server), "aether-cronet-bridge");
            bridgeAcceptThread.setDaemon(true);
            bridgeAcceptThread.start();
            Log.i(TAG, "CronetCarrier Unix bridge active at " + sockPath + " (0600 + SO_PEERCRED)");
        } catch (Throwable t) {
            Log.w(TAG, "Failed to start CronetCarrier Unix bridge: " + t.getMessage());
            stopBridgeServer();
        }
    }

    public static synchronized void stopBridgeServer() {
        bridgeRunning = false;
        if (bridgeServer != null) {
            try { bridgeServer.close(); } catch (Exception ignored) {}
            bridgeServer = null;
        }
        if (bridgeBindSock != null) {
            try { bridgeBindSock.close(); } catch (Exception ignored) {}
            bridgeBindSock = null;
        }
        if (!bridgeSockPath.isEmpty()) {
            try {
                //noinspection ResultOfMethodCallIgnored
                new File(bridgeSockPath).delete();
            } catch (Exception ignored) {}
            bridgeSockPath = "";
        }
    }

    private static void acceptLoop(Context ctx, LocalServerSocket server) {
        while (bridgeRunning) {
            try {
                final LocalSocket client = server.accept();
                getExecutor().execute(() -> handleBridgeClient(ctx, client));
            } catch (IOException e) {
                if (bridgeRunning) {
                    Log.w(TAG, "Cronet bridge accept stopped: " + e.getMessage());
                }
                break;
            }
        }
    }

    private static void handleBridgeClient(Context ctx, LocalSocket client) {
        try {
            Credentials creds = client.getPeerCredentials();
            if (creds == null || creds.getUid() != Process.myUid()) {
                Log.w(TAG, "Rejected Cronet bridge peer with wrong UID");
                client.close();
                return;
            }
            client.setSoTimeout(8000);
            BufferedInputStream in = new BufferedInputStream(client.getInputStream(), 16384);
            OutputStream out = client.getOutputStream();

            String line = readLineLimited(in, 4096);
            if (line == null || line.isEmpty()) {
                client.close();
                return;
            }
            JSONObject req = new JSONObject(line);
            String reqToken = req.optString("token", "");
            String expected = bridgeToken;
            if (expected.isEmpty() || !MessageDigest.isEqual(
                    reqToken.getBytes(StandardCharsets.UTF_8),
                    expected.getBytes(StandardCharsets.UTF_8))) {
                sendBridgeErr(out, "unauthorized token");
                client.close();
                return;
            }

            String url = req.optString("url", "").trim();
            String protocol = req.optString("protocol", PROTOCOL_WEBTRANS);
            String auth = req.optString("auth", "");
            String nonce = req.optString("nonce", "");
            String host = req.optString("host", "").trim();
            String sni = req.optString("sni", "").trim();
            String certPin = req.optString("cert_pin", "").trim();
            long ts = req.optLong("ts", 0L);

            // CL-09: Fail closed whenever an explicit cert_pin is configured because Cronet HttpEngine
            // bridge does not enforce arbitrary Reality SPKI pins.
            if (!certPin.isEmpty()) {
                sendBridgeErr(out, "cronet bridge does not support cert_pin (fail closed)");
                client.close();
                return;
            }

            if (!url.startsWith("https://") || auth.isEmpty() || nonce.length() != 32 || ts <= 0) {
                sendBridgeErr(out, "invalid cronet request parameters");
                client.close();
                return;
            }

            // CODE-P0-06: Strictly reject raw-IP endpoints (which fail Android system CA verification,
            // leak raw-IP SNI, and cause HLX8 EKM mismatch) and verify proper domain SNI alignment.
            String resolvedUrl;
            try {
                resolvedUrl = validateAndNormalizeEndpoint(url, host, sni);
            } catch (IllegalArgumentException e) {
                sendBridgeErr(out, e.getMessage() != null ? e.getMessage() : "invalid cronet endpoint");
                client.close();
                return;
            }

            bridgeSession(ctx, client, in, out, resolvedUrl, protocol, auth, ts, nonce);
        } catch (Throwable t) {
            try { client.close(); } catch (Exception ignored) {}
        }
    }

    private static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return true;
        String h = host.trim();
        if (h.startsWith("[") && h.endsWith("]")) return true;
        if (h.indexOf(':') >= 0) return true; // IPv6 literal
        String[] parts = h.split("\\.", -1);
        if (parts.length == 4) {
            boolean allDigits = true;
            for (String p : parts) {
                if (p.isEmpty() || p.length() > 3) {
                    allDigits = false;
                    break;
                }
                for (int i = 0; i < p.length(); i++) {
                    char c = p.charAt(i);
                    if (c < '0' || c > '9') {
                        allDigits = false;
                        break;
                    }
                }
                if (!allDigits) break;
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) {
                    allDigits = false;
                    break;
                }
            }
            if (allDigits) return true;
        }
        return false;
    }

    private static boolean isWebPkiDomain(String h) {
        if (h == null) return false;
        String lower = h.trim().toLowerCase();
        if (lower.isEmpty() || isIpLiteral(lower)) return false;
        if ("localhost".equals(lower) || lower.endsWith(".local") || lower.endsWith(".internal")) return false;
        return lower.indexOf('.') > 0 && !lower.startsWith(".") && !lower.endsWith(".");
    }

    private static String validateAndNormalizeEndpoint(String rawUrl, String host, String sni) {
        URI uri;
        try {
            uri = URI.create(rawUrl);
        } catch (Exception e) {
            throw new IllegalArgumentException("malformed cronet URL");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("cronet requires https scheme");
        }
        if (!host.isEmpty() && !isWebPkiDomain(host)) {
            throw new IllegalArgumentException("cronet disabled for raw-IP or non-WebPKI host");
        }
        String uriHost = uri.getHost();
        if (!isWebPkiDomain(uriHost)) {
            throw new IllegalArgumentException("cronet requires WebPKI domain hostname (raw IP rejected)");
        }
        if (!sni.isEmpty()) {
            if (!isWebPkiDomain(sni)) {
                throw new IllegalArgumentException("cronet rejected raw-IP or invalid SNI");
            }
            if (!sni.equalsIgnoreCase(uriHost)) {
                throw new IllegalArgumentException("cronet SNI must match WebPKI URL hostname");
            }
        }
        return rawUrl;
    }

    private static void sendBridgeErr(OutputStream out, String msg) {
        try {
            byte[] b = ("0" + msg.replace('\n', ' ') + "\n").getBytes(StandardCharsets.UTF_8);
            out.write(b);
            out.flush();
        } catch (Exception ignored) {}
    }

    private static String readLineLimited(InputStream is, int maxBytes) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
        while (baos.size() < maxBytes) {
            int b = is.read();
            if (b < 0) return baos.size() == 0 ? null : baos.toString("UTF-8");
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
        }
        return baos.toString("UTF-8");
    }

    /**
     * Bridges one authenticated Unix socket connection directly to an Android HttpEngine
     * BidirectionalStream, verifying HTTP 200 before signaling readiness to libaether_core.so.
     */
    private static void bridgeSession(
            Context ctx,
            LocalSocket client,
            InputStream unixIn,
            OutputStream unixOut,
            String endpointUrl,
            String protocol,
            String authToken,
            long unixTs,
            String nonceHex
    ) {
        HttpEngine eng = getEngine(ctx);
        if (eng == null) {
            sendBridgeErr(unixOut, "HttpEngine unavailable");
            try { client.close(); } catch (Exception ignored) {}
            return;
        }

        final CountDownLatch headersLatch = new CountDownLatch(1);
        final AtomicBoolean http200Verified = new AtomicBoolean(false);
        final AtomicBoolean closed = new AtomicBoolean(false);
        final String[] failReason = new String[]{""};
        final Object unixOutLock = new Object();
        final Object writeLock = new Object();
        final int writeBufSize = 16 * 1024;
        final int writePoolSize = 10;
        final ArrayDeque<ByteBuffer> writeQueue = new ArrayDeque<>();
        // CL-14: Pre-allocated reusable DirectByteBuffer pool eliminates per-packet off-heap allocation churn.
        final ArrayDeque<ByteBuffer> bufferPool = new ArrayDeque<>(writePoolSize);
        for (int i = 0; i < writePoolSize; i++) {
            bufferPool.addLast(ByteBuffer.allocateDirect(writeBufSize));
        }
        final boolean[] writeInFlight = new boolean[]{false};
        final boolean[] streamReady = new boolean[]{false};
        final BidirectionalStream[] streamHolder = new BidirectionalStream[1];

        Runnable closeAll = () -> {
            if (!closed.compareAndSet(false, true)) return;
            headersLatch.countDown();
            synchronized (writeLock) {
                writeQueue.clear();
                bufferPool.clear();
                writeLock.notifyAll();
            }
            BidirectionalStream s = streamHolder[0];
            if (s != null) {
                try { s.cancel(); } catch (Exception ignored) {}
            }
            try { client.close(); } catch (Exception ignored) {}
        };

        BidirectionalStream.Callback cb = new BidirectionalStream.Callback() {
            private final ByteBuffer readBuf = ByteBuffer.allocateDirect(32 * 1024);

            @Override
            public void onStreamReady(BidirectionalStream stream) {
                synchronized (writeLock) {
                    streamReady[0] = true;
                    pumpNextWriteLocked(stream);
                }
            }

            @Override
            public void onResponseHeadersReceived(BidirectionalStream stream, UrlResponseInfo info) {
                int code = info != null ? info.getHttpStatusCode() : 0;
                if (code != 200) {
                    failReason[0] = "HTTP " + code;
                    http200Verified.set(false);
                    headersLatch.countDown();
                    stream.cancel();
                    return;
                }
                // Write ready byte '1' strictly BEFORE calling stream.read() so downstream data
                // can never race ahead of the handshake ack on unixOut.
                synchronized (unixOutLock) {
                    if (closed.get()) {
                        stream.cancel();
                        return;
                    }
                    try {
                        unixOut.write(1);
                        unixOut.flush();
                        http200Verified.set(true);
                    } catch (IOException e) {
                        failReason[0] = "unix ack write failed: " + e.getMessage();
                        headersLatch.countDown();
                        closeAll.run();
                        return;
                    }
                }
                headersLatch.countDown();
                readBuf.clear();
                stream.read(readBuf);
            }

            @Override
            public void onReadCompleted(BidirectionalStream stream, UrlResponseInfo info, ByteBuffer buffer, boolean endOfStream) {
                if (!http200Verified.get() || closed.get()) {
                    closeAll.run();
                    return;
                }
                buffer.flip();
                if (buffer.remaining() > 0) {
                    byte[] chunk = new byte[buffer.remaining()];
                    buffer.get(chunk);
                    synchronized (unixOutLock) {
                        if (closed.get()) {
                            closeAll.run();
                            return;
                        }
                        try {
                            unixOut.write(chunk);
                            unixOut.flush();
                        } catch (IOException e) {
                            closeAll.run();
                            return;
                        }
                    }
                }
                if (endOfStream) {
                    closeAll.run();
                } else {
                    buffer.clear();
                    stream.read(buffer);
                }
            }

            @Override
            public void onWriteCompleted(BidirectionalStream stream, UrlResponseInfo info, ByteBuffer buffer, boolean endOfStream) {
                synchronized (writeLock) {
                    writeInFlight[0] = false;
                    if (!closed.get()) {
                        if (buffer != null && buffer.isDirect() && buffer.capacity() == writeBufSize && bufferPool.size() < writePoolSize) {
                            buffer.clear();
                            bufferPool.addLast(buffer);
                        }
                        pumpNextWriteLocked(stream);
                    }
                    writeLock.notifyAll();
                }
            }

            private void pumpNextWriteLocked(BidirectionalStream stream) {
                if (!streamReady[0] || writeInFlight[0] || closed.get()) return;
                ByteBuffer next = writeQueue.pollFirst();
                if (next == null) return;
                writeInFlight[0] = true;
                stream.write(next, false);
                stream.flush();
            }

            @Override
            public void onResponseTrailersReceived(BidirectionalStream stream, UrlResponseInfo info, HeaderBlock trailers) {}

            @Override
            public void onSucceeded(BidirectionalStream stream, UrlResponseInfo info) {
                closeAll.run();
            }

            @Override
            public void onFailed(BidirectionalStream stream, UrlResponseInfo info, HttpException error) {
                if (failReason[0].isEmpty()) {
                    failReason[0] = error != null && error.getMessage() != null ? error.getMessage() : "cronet stream failed";
                }
                closeAll.run();
            }

            @Override
            public void onCanceled(BidirectionalStream stream, UrlResponseInfo info) {
                if (failReason[0].isEmpty()) {
                    failReason[0] = "canceled";
                }
                closeAll.run();
            }
        };

        BidirectionalStream stream = eng.newBidirectionalStreamBuilder(endpointUrl, getExecutor(), cb)
                .setHttpMethod("POST")
                .addHeader("Content-Type", "application/octet-stream")
                .addHeader("X-Aether-Protocol", protocol)
                .addHeader("X-Aether-WT-TS", String.valueOf(unixTs))
                .addHeader("X-Aether-WT-Auth", authToken)
                .addHeader("X-Aether-WT-Nonce", nonceHex)
                .setDelayRequestHeadersUntilFirstFlushEnabled(false)
                .build();
        streamHolder[0] = stream;
        stream.start();

        // Wait strictly for HTTP 200 headers BEFORE pumping any upstream bytes!
        boolean signaled = false;
        try {
            signaled = headersLatch.await(7, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {}

        if (!signaled || !http200Verified.get()) {
            String reason = !failReason[0].isEmpty() ? failReason[0] : "timeout waiting for HTTP 200";
            synchronized (unixOutLock) {
                if (!http200Verified.get()) {
                    sendBridgeErr(unixOut, reason);
                }
            }
            closeAll.run();
            return;
        }

        try {
            client.setSoTimeout(0);

            byte[] buf = new byte[writeBufSize];
            while (!closed.get()) {
                int n = unixIn.read(buf);
                if (n <= 0) break;
                ByteBuffer bb = null;
                synchronized (writeLock) {
                    while (!closed.get() && (writeQueue.size() >= 8 || bufferPool.isEmpty())) {
                        try {
                            writeLock.wait(250);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                    if (closed.get()) break;
                    bb = bufferPool.pollFirst();
                }
                if (bb == null) break;
                bb.clear();
                bb.put(buf, 0, n);
                bb.flip();
                synchronized (writeLock) {
                    if (closed.get()) break;
                    writeQueue.addLast(bb);
                    if (streamReady[0] && !writeInFlight[0]) {
                        ByteBuffer next = writeQueue.pollFirst();
                        if (next != null) {
                            writeInFlight[0] = true;
                            stream.write(next, false);
                            stream.flush();
                        }
                    }
                }
            }
        } catch (IOException ignored) {
        } finally {
            closeAll.run();
        }
    }
}
