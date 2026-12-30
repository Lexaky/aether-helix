package com.aether.vpn;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;

/**
 * CL-01: Dedicated non-exported (android:exported="false") internal trampoline Activity
 * invoked exclusively by AetherTileService when Quick Settings Tile needs VPN consent
 * or foreground service launch. Exported MainActivity no longer honors auto-connect extras.
 */
public final class TileConnectActivity extends Activity {
    private static final String TAG = "AetherTileConnect";
    private static final int REQ_VPN_CONSENT = 4301;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (!AetherConfigStore.hasConfigFile(this)) {
            Intent open = new Intent(this, MainActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(open);
            finish();
            return;
        }
        Intent perm = VpnService.prepare(this);
        if (perm != null) {
            try {
                startActivityForResult(perm, REQ_VPN_CONSENT);
                return;
            } catch (Exception e) {
                Log.e(TAG, "VpnService.prepare activity launch failed", e);
                finish();
                return;
            }
        }
        launchVpnConnect();
        finish();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_CONSENT && resultCode == RESULT_OK) {
            launchVpnConnect();
        }
        finish();
    }

    private void launchVpnConnect() {
        try {
            Intent connect = new Intent(this, AetherVpnService.class);
            connect.setAction(AetherVpnService.ACTION_CONNECT);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(connect);
            } else {
                startService(connect);
            }
        } catch (Exception e) {
            Log.e(TAG, "TileConnectActivity failed to start AetherVpnService", e);
        }
    }
}
