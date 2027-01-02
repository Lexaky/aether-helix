package com.aether.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AUD-23 hardened configuration & state store shared across MainActivity and :vpn process.
 * - Encrypts stored PSK / aether:// config with Android Keystore AES-256-GCM (AES/GCM/NoPadding).
 * - Stores encrypted blobs and runtime state inside getNoBackupFilesDir() with chmod 0600.
 * - Transparently migrates and securely deletes any legacy plaintext SharedPreferences / aether_cfg.json.
 */
public final class AetherConfigStore {
    private static final String TAG = "AetherStore";
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String KEY_ALIAS = "aether_cfg_aes_gcm_v1";
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final String ENC_PREFIX = "AETHER-ENC-V1:";
    private static final int GCM_TAG_BITS = 128;

    private static final String LEGACY_PREFS = "aether_cfg_v1";
    private static final String LEGACY_CFG_FILE = "aether_cfg.json";
    private static final String ENC_CFG_FILE = "aether_cfg.enc";
    private static final String STATE_FILE = "aether_state.json";
    private static final String UI_PREFS_FILE = "aether_ui_prefs.json";

    public static final String STEALTH_BALANCED = "balanced";
    public static final String STEALTH_DAITA_MAX = "daita-max";
    public static final String DESYNC_AUTO = "";
    public static final String DESYNC_TLSREC_SOFT = "tlsrec_soft";
    public static final String DESYNC_TLSREC = "tlsrec";
    public static final String DESYNC_TCP_OOB = "tcp_oob";
    public static final String CARRIER_MAIL = "mail";
    public static final String MAIL_PROVIDER_YANDEX = "yandex";
    public static final String MAIL_PROVIDER_RAMBLER = "rambler";
    public static final String MAIL_PROVIDER_MAILRU = "mailru";
    public static final String MAIL_PROVIDER_CUSTOM = "custom";
    public static final boolean DEFAULT_SPLIT_TUNNEL = true;
    public static final boolean DEFAULT_UDP_RELAY = true;
    public static final String APP_FILTER_BLACKLIST = VpnLifecycleController.APP_FILTER_BLACKLIST;
    public static final String APP_FILTER_WHITELIST = VpnLifecycleController.APP_FILTER_WHITELIST;
    private static final Object UI_PREFS_LOCK = new Object();

    private AetherConfigStore() {}

    public static String normalizeMailProvider(String raw) {
        if (raw == null) return MAIL_PROVIDER_YANDEX;
        String s = raw.trim().toLowerCase();
        if (MAIL_PROVIDER_RAMBLER.equals(s)) return MAIL_PROVIDER_RAMBLER;
        if (MAIL_PROVIDER_MAILRU.equals(s) || "mail.ru".equals(s)) return MAIL_PROVIDER_MAILRU;
        if (MAIL_PROVIDER_CUSTOM.equals(s)) return MAIL_PROVIDER_CUSTOM;
        return MAIL_PROVIDER_YANDEX;
    }

    public static String defaultMailImapAddr(String provider) {
        String norm = normalizeMailProvider(provider);
        if (MAIL_PROVIDER_RAMBLER.equals(norm)) return "imap.rambler.ru:993";
        if (MAIL_PROVIDER_MAILRU.equals(norm)) return "imap.mail.ru:993";
        if (MAIL_PROVIDER_CUSTOM.equals(norm)) return "";
        return "imap.yandex.ru:993";
    }

    public static String normalizeStealthProfile(String raw) {
        if (raw == null) return STEALTH_BALANCED;
        String s = raw.trim().toLowerCase();
        if (STEALTH_DAITA_MAX.equals(s) || "daita".equals(s) || "max".equals(s) || "paranoid".equals(s)) {
            return STEALTH_DAITA_MAX;
        }
        return STEALTH_BALANCED;
    }

    public static String normalizeDesyncMode(String raw) {
        if (raw == null) return DESYNC_AUTO;
        String s = raw.trim().toLowerCase();
        if (DESYNC_TLSREC_SOFT.equals(s) || "soft".equals(s) || "soft_frag".equals(s) || "frag".equals(s)) {
            return DESYNC_TLSREC_SOFT;
        }
        if (DESYNC_TLSREC.equals(s)) {
            return DESYNC_TLSREC;
        }
        if (DESYNC_TCP_OOB.equals(s) || "oob".equals(s) || "tcpoob".equals(s)) {
            return DESYNC_TCP_OOB;
        }
        return DESYNC_AUTO;
    }

    private static SecretKey generateNewKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private static void deleteKeystoreKey() {
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS);
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to delete invalidated Keystore alias: " + e.getMessage());
        }
    }

    // M-17 / Code-F-10: ONLY KeyPermanentlyInvalidatedException represents permanent Keystore invalidation.
    // Transient UnrecoverableKeyException / InvalidKeyException / TEE / Direct Boot errors MUST NEVER
    // trigger Keystore key deletion or wipe the user's encrypted config!
    private static boolean isKeyPermanentlyInvalidated(Throwable t) {
        while (t != null) {
            if (t instanceof KeyPermanentlyInvalidatedException) {
                return true;
            }
            t = t.getCause();
        }
        return false;
    }

    // Lookup-only key accessor used by decryptWithKeystore(): NEVER deletes or regenerates KEY_ALIAS.
    private static SecretKey getExistingKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        if (!ks.containsAlias(KEY_ALIAS)) {
            return null;
        }
        KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
        if (entry instanceof KeyStore.SecretKeyEntry) {
            return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
        }
        return null;
    }

    // Encrypt-path key accessor: creates KEY_ALIAS if absent, or recreates ONLY on KeyPermanentlyInvalidatedException.
    private static SecretKey getOrCreateKeyForEncrypt() throws Exception {
        try {
            SecretKey existing = getExistingKey();
            if (existing != null) {
                return existing;
            }
        } catch (Exception e) {
            if (isKeyPermanentlyInvalidated(e)) {
                Log.w(TAG, "Android Keystore key permanently invalidated; recreating alias " + KEY_ALIAS);
                deleteKeystoreKey();
            } else {
                // Transient TEE / Direct Boot failure: propagate WITHOUT deleting existing key!
                throw e;
            }
        }
        return generateNewKey();
    }

    private static String encryptOnce(SecretKey key, String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length == 0 || iv.length > 255) {
            throw new IllegalStateException("Invalid Keystore GCM IV");
        }
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] blob = new byte[1 + iv.length + ct.length];
        blob[0] = (byte) iv.length;
        System.arraycopy(iv, 0, blob, 1, iv.length);
        System.arraycopy(ct, 0, blob, 1 + iv.length, ct.length);
        return ENC_PREFIX + Base64.encodeToString(blob, Base64.NO_WRAP);
    }

    private static String encryptWithKeystore(String plaintext) throws Exception {
        try {
            return encryptOnce(getOrCreateKeyForEncrypt(), plaintext);
        } catch (Exception e) {
            // M-17: Only delete/recreate Keystore alias on KeyPermanentlyInvalidatedException.
            if (isKeyPermanentlyInvalidated(e)) {
                Log.w(TAG, "Keystore key permanently invalidated during encrypt; resetting alias and retrying once");
                deleteKeystoreKey();
                return encryptOnce(generateNewKey(), plaintext);
            }
            throw e;
        }
    }

    private static String decryptWithKeystore(String encoded) throws Exception {
        if (encoded == null || !encoded.startsWith(ENC_PREFIX)) {
            throw new IllegalArgumentException("Unrecognized encrypted config format");
        }
        byte[] blob = Base64.decode(encoded.substring(ENC_PREFIX.length()), Base64.NO_WRAP);
        if (blob.length < 1 + 12 + 16) {
            throw new IllegalArgumentException("Truncated encrypted config blob");
        }
        int ivLen = blob[0] & 0xFF;
        if (ivLen < 12 || 1 + ivLen + 16 > blob.length) {
            throw new IllegalArgumentException("Invalid IV length in config blob");
        }
        byte[] iv = new byte[ivLen];
        System.arraycopy(blob, 1, iv, 0, ivLen);
        int ctLen = blob.length - 1 - ivLen;

        SecretKey key = getExistingKey();
        if (key == null) {
            throw new KeyStoreException("Android Keystore alias " + KEY_ALIAS + " not found");
        }
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] pt = cipher.doFinal(blob, 1 + ivLen, ctLen);
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static void backupUnreadableConfig(File encFile) {
        try {
            if (!encFile.exists()) return;
            File bak = new File(encFile.getParentFile(), ENC_CFG_FILE + ".bak");
            if (bak.exists()) {
                //noinspection ResultOfMethodCallIgnored
                bak.delete();
            }
            if (encFile.renameTo(bak)) {
                chmodPrivate(bak);
                Log.w(TAG, "Backed up unreadable encrypted config to " + bak.getName());
            } else {
                Log.w(TAG, "Failed to rename unreadable encrypted config to .bak; leaving intact");
            }
        } catch (Exception e) {
            Log.w(TAG, "backupUnreadableConfig warning: " + e.getMessage());
        }
    }

    private static void chmodPrivate(File f) {
        try {
            Os.chmod(f.getAbsolutePath(), 0600);
        } catch (Throwable ignored) {}
    }

    // CODE-P2-09: Cross-process safe atomic write using FileChannel.lock() + unique temp file
    // so MainActivity JVM and :vpn JVM never clobber a shared .tmp file.
    @SuppressWarnings("try")
    private static synchronized boolean writeAtomic(File target, String content) {
        File parent = target.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File lockFile = new File(parent, target.getName() + ".lock");
        File tmp = null;
        try (RandomAccessFile raf = new RandomAccessFile(lockFile, "rw");
             FileLock lock = raf.getChannel().lock()) {
            chmodPrivate(lockFile);
            tmp = File.createTempFile(target.getName() + ".", ".tmp", parent);
            chmodPrivate(tmp);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(content.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            chmodPrivate(tmp);
            if (!tmp.renameTo(target)) {
                try (FileOutputStream fos = new FileOutputStream(target)) {
                    fos.write(content.getBytes(StandardCharsets.UTF_8));
                    fos.getFD().sync();
                }
                chmodPrivate(target);
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            } else {
                chmodPrivate(target);
            }
            return true;
        } catch (Exception e) {
            Log.w(TAG, "writeAtomic failed for " + target.getName() + ": " + e.getMessage());
            if (tmp != null && tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            return false;
        }
    }

    private static String readFile(File f) {
        if (!f.exists() || !f.isFile()) return "";
        try (FileInputStream fis = new FileInputStream(f)) {
            int len = (int) Math.min(f.length(), 256 * 1024);
            byte[] data = new byte[len];
            int off = 0;
            while (off < data.length) {
                int n = fis.read(data, off, data.length - off);
                if (n < 0) break;
                off += n;
            }
            return new String(data, 0, off, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private static void purgeLegacyPlaintext(Context ctx) {
        try {
            File legacyFile = new File(ctx.getFilesDir(), LEGACY_CFG_FILE);
            if (legacyFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                legacyFile.delete();
            }
        } catch (Exception ignored) {}
        try {
            SharedPreferences sp = ctx.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE);
            if (sp.contains("cfg_json")) {
                sp.edit().remove("cfg_json").apply();
            }
        } catch (Exception ignored) {}
    }

    public static boolean saveConfigJson(Context ctx, String json) {
        if (json == null || json.trim().isEmpty()) return false;
        try {
            JSONObject parsed = new JSONObject(json);
            String profile = normalizeStealthProfile(parsed.optString("stealth_profile", STEALTH_BALANCED));
            parsed.put("stealth_profile", profile);
            boolean split = parsed.has("split_tunnel")
                    ? parsed.optBoolean("split_tunnel", DEFAULT_SPLIT_TUNNEL)
                    : readSplitTunnelPref(ctx);
            parsed.put("split_tunnel", split);
            String desync = parsed.has("desync_mode")
                    ? normalizeDesyncMode(parsed.optString("desync_mode", DESYNC_AUTO))
                    : readDesyncModePref(ctx);
            if (!desync.isEmpty()) {
                parsed.put("desync_mode", desync);
            } else {
                parsed.remove("desync_mode");
            }
            boolean udpRelay = parsed.has("udp_relay")
                    ? parsed.optBoolean("udp_relay", DEFAULT_UDP_RELAY)
                    : readUdpRelayPref(ctx);
            parsed.put("udp_relay", udpRelay);
            String normalized = parsed.toString();

            String encrypted = encryptWithKeystore(normalized);
            if (!writeAtomic(new File(ctx.getNoBackupFilesDir(), ENC_CFG_FILE), encrypted)) {
                return false;
            }
            saveUiPrefs(ctx, profile, split, desync, udpRelay);
            purgeLegacyPlaintext(ctx);
            return true;
        } catch (Exception e) {
            Log.e(TAG, "Failed to encrypt & save config with Android Keystore", e);
            return false;
        }
    }

    public static String loadConfigJson(Context ctx) {
        File encFile = new File(ctx.getNoBackupFilesDir(), ENC_CFG_FILE);
        String encRaw = readFile(encFile).trim();
        if (!encRaw.isEmpty()) {
            try {
                String plain = decryptWithKeystore(encRaw);
                purgeLegacyPlaintext(ctx);
                return plain;
            } catch (Exception e) {
                Log.e(TAG, "Keystore decrypt failed for aether_cfg.enc (" + e.getClass().getSimpleName() + "): " + e.getMessage());
                if (isKeyPermanentlyInvalidated(e)) {
                    // M-17: Only on KeyPermanentlyInvalidatedException quarantine ciphertext to .bak
                    // (never silent delete!) and clear invalidated alias so user can re-import cleanly.
                    backupUnreadableConfig(encFile);
                    deleteKeystoreKey();
                    saveState(ctx, false, false, "", "", "Ключ Android Keystore сброшен системой (копия .bak сохранена) — импортируйте aether:// заново");
                }
                // On transient errors (UnrecoverableKeyException, InvalidKeyException, Direct Boot, TEE hiccup),
                // fail closed WITHOUT deleting Keystore key or encFile and WITHOUT falling through to overwrite!
                return "";
            }
        }

        // Clean one-time migration from legacy plaintext aether_cfg.json
        File legacyFile = new File(ctx.getFilesDir(), LEGACY_CFG_FILE);
        String legacyJson = readFile(legacyFile).trim();
        if (!legacyJson.isEmpty()) {
            Log.i(TAG, "Migrating legacy plaintext aether_cfg.json -> Keystore AES-GCM encrypted store");
            saveConfigJson(ctx, legacyJson);
            return legacyJson;
        }

        // Clean one-time migration from legacy SharedPreferences (aether_cfg_v1)
        try {
            SharedPreferences sp = ctx.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE);
            String legacyPrefs = sp.getString("cfg_json", "");
            if (legacyPrefs != null && !legacyPrefs.trim().isEmpty()) {
                Log.i(TAG, "Migrating legacy SharedPreferences PSK -> Keystore AES-GCM encrypted store");
                saveConfigJson(ctx, legacyPrefs.trim());
                return legacyPrefs.trim();
            }
        } catch (Exception ignored) {}

        return "";
    }

    /**
     * Fast non-blocking existence check (no Keystore IPC) for synchronous TileService.onClick().
     */
    public static boolean hasConfigFile(Context ctx) {
        try {
            File enc = new File(ctx.getNoBackupFilesDir(), ENC_CFG_FILE);
            if (enc.isFile() && enc.length() > 0) return true;
            File legacy = new File(ctx.getFilesDir(), LEGACY_CFG_FILE);
            return legacy.isFile() && legacy.length() > 0;
        } catch (Exception ignored) {
            return false;
        }
    }

    public static boolean hasValidConfig(Context ctx) {
        try {
            String raw = loadConfigJson(ctx);
            if (raw.isEmpty()) return false;
            JSONObject o = new JSONObject(raw);
            if (o.optString("psk", "").trim().isEmpty()) return false;
            if (CARRIER_MAIL.equalsIgnoreCase(o.optString("carrier", "").trim())) {
                String user = o.optString("mail_user", "").trim();
                String pass = o.optString("mail_pass", "").trim();
                if (user.isEmpty() || pass.isEmpty()) return false;
                String prov = normalizeMailProvider(o.optString("mail_provider", MAIL_PROVIDER_YANDEX));
                if (MAIL_PROVIDER_CUSTOM.equals(prov) && o.optString("mail_imap_addr", "").trim().isEmpty()) {
                    return false;
                }
                return true;
            }
            return !o.optString("host", "").trim().isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

    private static JSONObject readUiPrefs(Context ctx) {
        try {
            String pref = readFile(new File(ctx.getNoBackupFilesDir(), UI_PREFS_FILE));
            if (!pref.isEmpty()) {
                return new JSONObject(pref);
            }
        } catch (Exception ignored) {}
        return new JSONObject();
    }

    private static boolean readSplitTunnelPref(Context ctx) {
        return readUiPrefs(ctx).optBoolean("split_tunnel", DEFAULT_SPLIT_TUNNEL);
    }

    private static String readDesyncModePref(Context ctx) {
        return normalizeDesyncMode(readUiPrefs(ctx).optString("desync_mode", DESYNC_AUTO));
    }

    private static boolean readUdpRelayPref(Context ctx) {
        return readUiPrefs(ctx).optBoolean("udp_relay", DEFAULT_UDP_RELAY);
    }

    private static void saveUiPrefs(Context ctx, String profile, boolean splitTunnel, String desyncMode, boolean udpRelay) {
        synchronized (UI_PREFS_LOCK) {
            try {
                JSONObject o = readUiPrefs(ctx);
                o.put("stealth_profile", normalizeStealthProfile(profile));
                o.put("split_tunnel", splitTunnel);
                o.put("desync_mode", normalizeDesyncMode(desyncMode));
                o.put("udp_relay", udpRelay);
                writeAtomic(new File(ctx.getNoBackupFilesDir(), UI_PREFS_FILE), o.toString());
            } catch (Exception ignored) {}
        }
    }

    public static String getAppFilterMode(Context ctx) {
        synchronized (UI_PREFS_LOCK) {
            return VpnLifecycleController.normalizeAppFilterMode(
                    readUiPrefs(ctx).optString("app_filter_mode", APP_FILTER_BLACKLIST)
            );
        }
    }

    public static void setAppFilterMode(Context ctx, String mode) {
        String norm = VpnLifecycleController.normalizeAppFilterMode(mode);
        synchronized (UI_PREFS_LOCK) {
            try {
                JSONObject o = readUiPrefs(ctx);
                o.put("app_filter_mode", norm);
                writeAtomic(new File(ctx.getNoBackupFilesDir(), UI_PREFS_FILE), o.toString());
            } catch (Exception ignored) {}
        }
    }

    private static String appFilterPackagesKey(String mode) {
        return APP_FILTER_WHITELIST.equals(VpnLifecycleController.normalizeAppFilterMode(mode))
                ? "app_whitelist"
                : "app_blacklist";
    }

    public static Set<String> getAppFilterPackages(Context ctx, String mode) {
        String key = appFilterPackagesKey(mode);
        Set<String> out = new LinkedHashSet<>();
        synchronized (UI_PREFS_LOCK) {
            try {
                JSONArray arr = readUiPrefs(ctx).optJSONArray(key);
                if (arr != null) {
                    int n = Math.min(arr.length(), VpnLifecycleController.MAX_APP_FILTER_PACKAGES);
                    for (int i = 0; i < n; i++) {
                        String pkg = arr.optString(i, "").trim();
                        if (VpnLifecycleController.isValidPackageName(pkg)) {
                            out.add(pkg);
                        }
                    }
                }
            } catch (Exception ignored) {}
        }
        return out;
    }

    public static void setAppFilterPackages(Context ctx, String mode, Collection<String> packages) {
        String key = appFilterPackagesKey(mode);
        Set<String> clean = new LinkedHashSet<>();
        if (packages != null) {
            for (String raw : packages) {
                if (clean.size() >= VpnLifecycleController.MAX_APP_FILTER_PACKAGES) {
                    break;
                }
                if (VpnLifecycleController.isValidPackageName(raw)) {
                    clean.add(raw.trim());
                }
            }
        }
        List<String> sorted = new ArrayList<>(clean);
        Collections.sort(sorted);
        synchronized (UI_PREFS_LOCK) {
            try {
                JSONObject o = readUiPrefs(ctx);
                JSONArray arr = new JSONArray();
                for (String pkg : sorted) {
                    arr.put(pkg);
                }
                o.put(key, arr);
                writeAtomic(new File(ctx.getNoBackupFilesDir(), UI_PREFS_FILE), o.toString());
            } catch (Exception ignored) {}
        }
    }

    public static void setStealthProfile(Context ctx, String profile) {
        String norm = normalizeStealthProfile(profile);
        saveUiPrefs(ctx, norm, readSplitTunnelPref(ctx), readDesyncModePref(ctx), readUdpRelayPref(ctx));
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                cfg.put("stealth_profile", norm);
                saveConfigJson(ctx, cfg.toString());
            }
        } catch (Exception ignored) {}
    }

    public static String getStealthProfile(Context ctx) {
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                if (cfg.has("stealth_profile")) {
                    return normalizeStealthProfile(cfg.optString("stealth_profile", STEALTH_BALANCED));
                }
            }
        } catch (Exception ignored) {}
        return normalizeStealthProfile(readUiPrefs(ctx).optString("stealth_profile", STEALTH_BALANCED));
    }

    public static void setSplitTunnelEnabled(Context ctx, boolean enabled) {
        saveUiPrefs(ctx, getStealthProfile(ctx), enabled, readDesyncModePref(ctx), readUdpRelayPref(ctx));
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                cfg.put("split_tunnel", enabled);
                saveConfigJson(ctx, cfg.toString());
            }
        } catch (Exception ignored) {}
    }

    public static boolean isSplitTunnelEnabled(Context ctx) {
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                if (cfg.has("split_tunnel")) {
                    return cfg.optBoolean("split_tunnel", DEFAULT_SPLIT_TUNNEL);
                }
            }
        } catch (Exception ignored) {}
        return readSplitTunnelPref(ctx);
    }

    public static void setDesyncMode(Context ctx, String mode) {
        String norm = normalizeDesyncMode(mode);
        saveUiPrefs(ctx, getStealthProfile(ctx), readSplitTunnelPref(ctx), norm, readUdpRelayPref(ctx));
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                if (norm.isEmpty()) {
                    cfg.remove("desync_mode");
                } else {
                    cfg.put("desync_mode", norm);
                }
                saveConfigJson(ctx, cfg.toString());
            }
        } catch (Exception ignored) {}
    }

    public static String getDesyncMode(Context ctx) {
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                if (cfg.has("desync_mode")) {
                    return normalizeDesyncMode(cfg.optString("desync_mode", DESYNC_AUTO));
                }
            }
        } catch (Exception ignored) {}
        return readDesyncModePref(ctx);
    }

    public static void setUdpRelayEnabled(Context ctx, boolean enabled) {
        saveUiPrefs(ctx, getStealthProfile(ctx), readSplitTunnelPref(ctx), readDesyncModePref(ctx), enabled);
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                cfg.put("udp_relay", enabled);
                saveConfigJson(ctx, cfg.toString());
            }
        } catch (Exception ignored) {}
    }

    public static boolean isUdpRelayEnabled(Context ctx) {
        try {
            String raw = loadConfigJson(ctx);
            if (!raw.isEmpty()) {
                JSONObject cfg = new JSONObject(raw);
                if (cfg.has("udp_relay")) {
                    return cfg.optBoolean("udp_relay", DEFAULT_UDP_RELAY);
                }
            }
        } catch (Exception ignored) {}
        return readUdpRelayPref(ctx);
    }

    public static void saveState(Context ctx, boolean wantConnected, boolean running, String carrier, String host, String lastError) {
        try {
            JSONObject s = new JSONObject();
            s.put("want_connected", wantConnected);
            s.put("running", running);
            s.put("carrier", carrier != null ? carrier : "");
            s.put("host", host != null ? host : "");
            s.put("last_error", lastError != null ? lastError : "");
            s.put("updated_ms", System.currentTimeMillis());
            writeAtomic(new File(ctx.getNoBackupFilesDir(), STATE_FILE), s.toString());
        } catch (Exception ignored) {}
    }

    public static JSONObject loadState(Context ctx) {
        try {
            String raw = readFile(new File(ctx.getNoBackupFilesDir(), STATE_FILE));
            if (!raw.isEmpty()) return new JSONObject(raw);
        } catch (Exception ignored) {}
        return new JSONObject();
    }

    public static boolean isWantConnected(Context ctx) {
        return loadState(ctx).optBoolean("want_connected", false);
    }

    public static String getLastError(Context ctx) {
        return loadState(ctx).optString("last_error", "");
    }
}
