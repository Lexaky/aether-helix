package com.aether.vpn;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.util.Log;

import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Android Quick Settings Tile ("Aether Helix") for instant 1-tap connect/disconnect.
 * AUD-27 hardened: ALL IPC, Unix socket status checks, and encrypted config reads run on
 * a dedicated background executor — zero NetworkOnMainThreadException or UI thread I/O!
 */
public class AetherTileService extends TileService {
    private static final String TAG = "AetherTile";

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService bgExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-tile-bg");
        t.setDaemon(true);
        return t;
    });

    public static void requestRefresh(Context ctx) {
        try {
            TileService.requestListeningState(ctx, new ComponentName(ctx, AetherTileService.class));
        } catch (Exception e) {
            Log.w(TAG, "requestListeningState warning: " + e.getMessage());
        }
    }

    @Override
    public void onTileAdded() {
        super.onTileAdded();
        updateTileUiAsync();
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTileUiAsync();
    }

    @Override
    public void onDestroy() {
        bgExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (AetherVpnService.isVpnRunning || AetherVpnService.isConnecting) {
            renderTile(Tile.STATE_INACTIVE, "Aether Helix", "Отключение...");
            Intent stop = new Intent(this, AetherVpnService.class);
            stop.setAction(AetherVpnService.ACTION_DISCONNECT);
            startService(stop);
            return;
        }

        // Validate encrypted config off the main UI thread (AUD-27, CODE-P3-03: never pass plaintext PSK in Intent).
        final Context appCtx = getApplicationContext();
        bgExec.execute(() -> {
            final boolean valid = AetherConfigStore.hasValidConfig(appCtx);
            mainHandler.post(() -> {
                if (!valid) {
                    openMainActivity(false);
                    return;
                }
                Intent vpnPerm = VpnService.prepare(AetherTileService.this);
                if (vpnPerm != null) {
                    openMainActivity(true);
                    return;
                }
                renderTile(Tile.STATE_ACTIVE, "Aether Helix", "Подключение...");
                Intent connect = new Intent(AetherTileService.this, AetherVpnService.class);
                connect.setAction(AetherVpnService.ACTION_CONNECT);
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(connect);
                    } else {
                        startService(connect);
                    }
                } catch (Exception e) {
                    Log.e(TAG, "Tile startForegroundService failed", e);
                    openMainActivity(true);
                }
            });
        });
    }

    private void openMainActivity(boolean autoConnect) {
        Intent intent = new Intent(this, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        if (autoConnect) {
            intent.putExtra(MainActivity.EXTRA_AUTO_CONNECT, true);
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                PendingIntent pi = PendingIntent.getActivity(
                        this, 77, intent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
                );
                startActivityAndCollapse(pi);
            } else {
                //noinspection deprecation
                startActivityAndCollapse(intent);
            }
        } catch (Exception e) {
            Log.w(TAG, "startActivityAndCollapse failed, falling back to startActivity", e);
            startActivity(intent);
        }
    }

    private void updateTileUiAsync() {
        // Fast path for live in-process :vpn flags without blocking main thread.
        if (AetherVpnService.isConnecting) {
            renderTile(Tile.STATE_ACTIVE, "Aether Helix", "Подключение...");
            return;
        }
        if (AetherVpnService.isVpnRunning) {
            String car = AetherVpnService.activeCarrierLabel;
            String host = AetherVpnService.activeHostLabel;
            String sub = !car.isEmpty() ? car.toUpperCase() : "HELIX";
            if (!host.isEmpty()) sub = sub + " • " + host;
            renderTile(Tile.STATE_ACTIVE, "Aether Helix", sub);
            return;
        }

        // Offload state file + Unix socket IPC status check to background executor (AUD-27).
        final Context appCtx = getApplicationContext();
        bgExec.execute(() -> {
            int targetState = Tile.STATE_INACTIVE;
            String targetSub = "Настроить";
            try {
                JSONObject st = AetherConfigStore.loadState(appCtx);
                if (st.optBoolean("running", false) && AetherCoreBridge.isApiAlive(appCtx)) {
                    targetState = Tile.STATE_ACTIVE;
                    targetSub = st.optString("carrier", "HELIX").toUpperCase();
                } else {
                    targetSub = AetherConfigStore.hasValidConfig(appCtx) ? "Отключено" : "Настроить";
                }
            } catch (Exception e) {
                Log.w(TAG, "Tile bg status check warning: " + e.getMessage());
            }
            final int finalState = targetState;
            final String finalSub = targetSub;
            mainHandler.post(() -> renderTile(finalState, "Aether Helix", finalSub));
        });
    }

    private void renderTile(int state, String label, String subtitle) {
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setState(state);
        tile.setLabel(label);
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_qs_aether));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.setSubtitle(subtitle);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.setStateDescription(subtitle);
        }
        tile.updateTile();
    }
}
