package com.aether.vpn;

import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Zero-dependency JVM unit tests for Android VPN lifecycle & deep-link logic (IMPROVEMENT_PLAN_V2 §E4).
 * Run with:
 *   javac -encoding UTF-8 -source 11 -target 11 -d out android/app/src/com/aether/vpn/VpnLifecycleController.java android/test/com/aether/vpn/VpnLifecycleControllerTest.java
 *   java -ea -cp out com.aether.vpn.VpnLifecycleControllerTest
 */
public final class VpnLifecycleControllerTest {
    private static int passed = 0;

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static void checkEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAIL: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void testStartupConnectAndDisconnectSerialization() {
        AtomicLong clock = new AtomicLong(10_000L);
        VpnLifecycleController ctrl = new VpnLifecycleController(clock::get);

        long gen1 = ctrl.beginConnect();
        check(ctrl.isConnecting(), "beginConnect sets connecting");
        check(!ctrl.isRunning(), "not running before markConnected");
        check(!ctrl.isStale(gen1), "gen1 active");

        // Rapid user toggle: disconnect supersedes in-flight gen1 before TUN attach completes.
        long gen2 = ctrl.beginDisconnect(false, "");
        check(gen2 > gen1, "disconnect bumps monotonic generation");
        check(ctrl.isStale(gen1), "gen1 becomes stale immediately on disconnect");
        check(!ctrl.markConnected(gen1, "helix", "203.0.113.10"), "stale gen1 MUST NOT mark VPN running");
        check(!ctrl.isRunning(), "VPN stays stopped after stale connect completion");
        check(ctrl.finishDisconnect(gen2, false), "gen2 completes disconnect cleanly");

        // Fresh connect succeeds.
        long gen3 = ctrl.beginConnect();
        check(ctrl.markConnected(gen3, "helix", "203.0.113.10"), "gen3 marks connected");
        check(ctrl.isRunning(), "VPN running after gen3");
        checkEq("helix", ctrl.getActiveCarrier(), "carrier saved");
        checkEq("203.0.113.10", ctrl.getActiveHost(), "host saved");
        passed++;
    }

    private static void testVpnPermissionRevoke() {
        AtomicLong clock = new AtomicLong(20_000L);
        VpnLifecycleController ctrl = new VpnLifecycleController(clock::get);

        long gen1 = ctrl.beginConnect();
        check(ctrl.markConnected(gen1, "helix", "example.com"), "initial connect succeeds");
        check(ctrl.onNetworkAvailable(gen1, 1001L, "wifi") == null, "initial network recorded silently");

        long revokeGen = ctrl.onRevoke();
        check(revokeGen > gen1, "onRevoke bumps generation");
        check(!ctrl.isRunning(), "onRevoke stops running flag immediately");
        check(!ctrl.isConnecting(), "onRevoke clears connecting flag immediately");
        checkEq(VpnLifecycleController.REVOKE_ERROR_RU, ctrl.getLastError(), "revoke error preserved for user");
        check(ctrl.isStale(gen1), "revoked generation is stale");
        check(ctrl.onNetworkAvailable(gen1, 2002L, "cellular") == null, "revoked session ignores network callbacks");
        check(ctrl.finishDisconnect(revokeGen, true), "finishDisconnect keeps revoke error");
        checkEq(VpnLifecycleController.REVOKE_ERROR_RU, ctrl.getLastError(), "revoke error survives finishDisconnect");
        passed++;
    }

    private static void testNetworkChangePropagationAndDebounce() {
        AtomicLong clock = new AtomicLong(50_000L);
        VpnLifecycleController ctrl = new VpnLifecycleController(clock::get);

        long gen = ctrl.beginConnect();
        check(ctrl.markConnected(gen, "helix", "203.0.113.10"), "connected");

        // 1. Initial network callback right after VPN start must NOT fire spurious handover.
        check(ctrl.onNetworkAvailable(gen, 101L, "wifi") == null, "initial network suppressed");
        checkEq(101L, ctrl.getActiveNetworkHandle(), "active handle recorded");

        // 2. Duplicate callback for same handle does NOT fire handover.
        clock.addAndGet(2000L);
        check(ctrl.onNetworkAvailable(gen, 101L, "wifi") == null, "same handle does not trigger handover");

        // 3. Switch Wi-Fi -> LTE triggers handover.
        VpnLifecycleController.NetworkTransition tr1 = ctrl.onNetworkAvailable(gen, 202L, "cellular");
        check(tr1 != null, "Wi-Fi -> LTE emits transition");
        checkEq("underlying-network-switched", tr1.reason, "switch reason");
        checkEq("cellular", tr1.netType, "switch netType");

        // 4. Rapid flap within 750ms debounce window is suppressed.
        clock.addAndGet(400L);
        check(ctrl.onNetworkAvailable(gen, 101L, "wifi") == null, "rapid <750ms flap debounced");

        // 5. Switch after >= 750ms succeeds.
        clock.addAndGet(500L);
        VpnLifecycleController.NetworkTransition tr2 = ctrl.onNetworkAvailable(gen, 303L, "cellular");
        check(tr2 != null, "switch after debounce emits transition");
        checkEq("underlying-network-switched", tr2.reason, "post-debounce switch reason");

        // 6. Losing an unrelated handle does not clear active handle.
        check(!ctrl.onNetworkLost(gen, 999L), "unrelated handle loss ignored");
        checkEq(303L, ctrl.getActiveNetworkHandle(), "active handle unchanged");

        // 7. Losing active handle resets to 0; next available network fires restored handover.
        check(ctrl.onNetworkLost(gen, 303L), "active handle loss resets handle");
        checkEq(0L, ctrl.getActiveNetworkHandle(), "active handle cleared");
        clock.addAndGet(1000L);
        VpnLifecycleController.NetworkTransition tr3 = ctrl.onNetworkAvailable(gen, 404L, "wifi");
        check(tr3 != null, "restored network emits transition");
        checkEq("underlying-network-restored", tr3.reason, "restored reason");
        checkEq("wifi", tr3.netType, "restored netType");

        // 8. After onDestroy, all callbacks become stale and suppressed.
        ctrl.markDestroyed();
        check(ctrl.isDestroyed(), "destroyed flag set");
        clock.addAndGet(2000L);
        check(ctrl.onNetworkAvailable(gen, 505L, "cellular") == null, "destroyed controller suppresses callbacks");
        passed++;
    }

    private static void testExtractAetherUriDeepLinkAndQr() {
        checkEq(
                "aether://psk@203.0.113.10:443?sni=github.com",
                VpnLifecycleController.extractAetherUri("aether://psk@203.0.113.10:443?sni=github.com"),
                "direct aether URI"
        );
        checkEq(
                "aether-pool://abc123",
                VpnLifecycleController.extractAetherUri("  Key: (aether-pool://abc123)\nEnjoy! "),
                "embedded aether-pool URI with punctuation"
        );
        checkEq(
                "aether://key@host:443?carrier=auto",
                VpnLifecycleController.extractAetherUri("Scan QR: \"aether://key@host:443?carrier=auto\";"),
                "quoted QR payload"
        );
        check(VpnLifecycleController.extractAetherUri("https://example.com") == null, "reject non-aether URL");
        check(VpnLifecycleController.extractAetherUri("aether://") == null, "reject empty scheme");
        check(VpnLifecycleController.extractAetherUri(null) == null, "reject null");
        passed++;
    }

    private static void testUiConnectingStatePreservedAcrossPolls() {
        long t0 = 1_000_000L;
        // 1. User just tapped Connect (t0); 2s later core is still dialing and :vpn hasn't flushed state yet.
        check(VpnLifecycleController.isUiConnecting(false, false, false, t0 - 5000L, t0, t0 + 2000L),
                "keep connecting during initial 2s dial before store write");
        // 2. :vpn persisted want_connected=true, running=false -> stays connecting for full 7.5s Mail/Helix dial.
        check(VpnLifecycleController.isUiConnecting(false, true, false, t0 + 500L, t0, t0 + 8000L),
                "keep connecting while :vpn reports want_connected=true");
        // 3. Even when started from Quick Tile (localConnectReqMs=0), store want_connected=true shows connecting.
        check(VpnLifecycleController.isUiConnecting(false, true, false, t0 + 500L, 0L, t0 + 5000L),
                "show connecting when started from Quick Settings Tile");
        // 4. Once :vpn persists a failure after t0 (want_connected=false), immediately drop connecting state.
        check(!VpnLifecycleController.isUiConnecting(false, false, false, t0 + 3000L, t0, t0 + 3500L),
                "clear connecting immediately on post-click failure");
        // 5. Once coreRunning=true, connecting becomes false.
        check(!VpnLifecycleController.isUiConnecting(true, true, true, t0 + 7000L, t0, t0 + 7500L),
                "clear connecting once connected");
        // 6. Stale >45s want_connected never hangs UI forever.
        check(!VpnLifecycleController.isUiConnecting(false, true, false, t0, 0L, t0 + 50_000L),
                "expire stale connecting state after 45s");
        passed++;
    }

    private static void testBroadDirectDomainValidation() {
        // CL-01 / CL-13 / R2-CO-12: Full alignment with core.ValidateDirectDomainRule!
        check(VpnLifecycleController.isBroadDirectDomainEntry("*"), "wildcard * is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("."), "root dot is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry(".."), "double dot is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("com"), "bare TLD com is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("ru"), "bare TLD ru is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("domain:."), "domain:. is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("domain:*"), "domain:* is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("domain:0.0.0.0/0"), "domain:0.0.0.0/0 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("full:org"), "full:org bare TLD is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("0.0.0.0"), "unspecified 0.0.0.0 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("::"), "unspecified :: is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("::ffff:0.0.0.0"), "unspecified ::ffff:0.0.0.0 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("::ffff:0.0.0.0/96"), "IPv4-mapped ::ffff:0.0.0.0/96 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("::ffff:192.0.0.0/104"), "IPv4-mapped /104 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("0.0.0.0/0"), "0.0.0.0/0 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("0.0.0.0/1"), "0.0.0.0/1 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("128.0.0.0/8"), "/8 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("::/0"), "::/0 is broad");
        check(VpnLifecycleController.isBroadDirectDomainEntry("2000::/3"), "v6 /3 is broad");
        check(!VpnLifecycleController.isSafeDirectDomainEntry("0.0.0.0/0"), "0.0.0.0/0 unsafe");
        check(!VpnLifecycleController.isSafeDirectDomainEntry("  "), "blank unsafe");

        check(VpnLifecycleController.isSafeDirectDomainEntry("gosuslugi.ru"), "normal domain safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("domain:sberbank.ru"), "domain: prefix safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("full:online.sberbank.ru"), "full: prefix safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("194.54.14.0/24"), "v4 /24 safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("194.54.14.131"), "single v4 IP safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("::ffff:192.168.0.0/112"), "IPv4-mapped /112 safe");
        check(VpnLifecycleController.isSafeDirectDomainEntry("2a02:6b8::/32"), "v6 /32 safe");
        passed++;
    }

    private static void testSupersededByConnectPreservesAtomicTunSwap() {
        // R2-CO-10: Distinguish superseded-by-connect from disconnect/revoke/destroy.
        AtomicLong clock = new AtomicLong(30_000L);
        VpnLifecycleController ctrl = new VpnLifecycleController(clock::get);

        long gen1 = ctrl.beginConnect();
        check(ctrl.markConnected(gen1, "helix", "203.0.113.10"), "gen1 connected");

        // User initiates reconnect (gen2), then changes settings and reconnects again (gen3).
        long gen2 = ctrl.beginConnect();
        long gen3 = ctrl.beginConnect();
        check(ctrl.isStale(gen2), "gen2 is stale after gen3");
        check(ctrl.isSupersededByConnect(gen2), "gen2 MUST report superseded-by-connect so live tun0 stays open");
        check(!ctrl.isSupersededByConnect(gen3), "active gen3 is not superseded");

        // If user disconnects (gen4), superseded-by-connect MUST become false immediately!
        long gen4 = ctrl.beginDisconnect(false, "");
        check(!ctrl.isSupersededByConnect(gen2), "disconnect clears superseded-by-connect for gen2");
        check(!ctrl.isSupersededByConnect(gen3), "disconnect clears superseded-by-connect for gen3");
        check(!ctrl.isSupersededByConnect(gen4), "gen4 is not superseded");

        // If service is destroyed while connecting, superseded-by-connect MUST be false!
        long gen5 = ctrl.beginConnect();
        ctrl.markDestroyed();
        check(!ctrl.isSupersededByConnect(gen5), "destroy clears superseded-by-connect");
        passed++;
    }

    private static void testExternalImportMailCredentialClearing() {
        // CL-01: External import switching to mail or changing IMAP server/provider MUST clear saved IMAP creds.
        check(VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                "auto", "yandex", "imap.yandex.ru:993", "mail", false, "", false, ""),
                "switching carrier to mail clears creds");
        check(VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                "mail", "yandex", "imap.yandex.ru:993", "mail", false, "", true, "evil.attacker:993"),
                "changing mail_imap_addr clears creds");
        check(VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                "mail", "yandex", "imap.yandex.ru:993", "mail", true, "rambler", false, ""),
                "changing mail_provider clears creds");
        check(!VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                "auto", "yandex", "imap.yandex.ru:993", "helix", false, "", false, ""),
                "normal non-mail import without mail field changes keeps creds");
        check(!VpnLifecycleController.shouldClearMailCredentialsOnExternalImport(
                "mail", "yandex", "imap.yandex.ru:993", "mail", true, "yandex", true, "imap.yandex.ru:993"),
                "same mail provider and IMAP address keeps creds");
        passed++;
    }

    private static void testPerAppFilterPlanBlacklistWhitelistAndStrictMode() {
        String self = "com.aether.vpn";
        String[] builtinRu = new String[]{"ru.sberbankmobile", "ru.ozon.app.android"};

        // 1. Default blacklist with 0 user apps + splitTunnel=true includes self + built-in RU packages.
        VpnLifecycleController.AppFilterPlan p1 = VpnLifecycleController.resolveAppFilterPlan(
                null, Collections.emptyList(), self, true, false, builtinRu
        );
        check(!p1.useAllowedList, "default mode uses disallowed list");
        check(p1.error == null, "default blacklist has no error");
        check(p1.packages.contains(self), "self excluded from VPN");
        check(p1.packages.contains("ru.sberbankmobile"), "built-in RU included when splitTunnel=true");
        checkEq(3, p1.packages.size(), "exact count in default blacklist");

        // 2. Blacklist with user apps + splitTunnel=false excludes ONLY self + user apps (not built-in RU).
        VpnLifecycleController.AppFilterPlan p2 = VpnLifecycleController.resolveAppFilterPlan(
                "blacklist", Arrays.asList("org.telegram.messenger", "bad pkg", "", "com.aether.vpn"), self, false, false, builtinRu
        );
        check(!p2.useAllowedList, "blacklist uses disallowed list");
        check(p2.error == null, "blacklist with user apps valid");
        check(p2.packages.contains(self), "self present");
        check(p2.packages.contains("org.telegram.messenger"), "user app excluded");
        check(!p2.packages.contains("ru.sberbankmobile"), "built-in RU omitted when splitTunnel=false");
        checkEq(2, p2.packages.size(), "invalid/duplicate entries stripped");

        // 3. Whitelist uses ONLY addAllowedApplication and STRICTLY strips selfPackage (prevents VPN loop).
        VpnLifecycleController.AppFilterPlan p3 = VpnLifecycleController.resolveAppFilterPlan(
                "whitelist", Arrays.asList("com.google.android.youtube", self, "com.android.chrome"), self, true, false, builtinRu
        );
        check(p3.useAllowedList, "whitelist switches to allowed list");
        check(p3.error == null, "non-empty whitelist valid");
        check(!p3.packages.contains(self), "whitelist MUST NEVER contain selfPackage");
        check(p3.packages.contains("com.google.android.youtube"), "youtube allowed");
        check(p3.packages.contains("com.android.chrome"), "chrome allowed");
        checkEq(2, p3.packages.size(), "only valid non-self apps allowed");

        // 4. Empty whitelist (or whitelist containing only self) fails closed with clear error.
        VpnLifecycleController.AppFilterPlan p4 = VpnLifecycleController.resolveAppFilterPlan(
                "whitelist", Collections.singletonList(self), self, true, false, builtinRu
        );
        check(p4.useAllowedList, "empty whitelist still flags allowed mode");
        check(p4.error != null && !p4.error.isEmpty(), "empty whitelist must fail closed with error");

        // 5. StrictMode overrides BOTH blacklist and whitelist -> ONLY selfPackage disallowed (R2-CO-03).
        VpnLifecycleController.AppFilterPlan p5 = VpnLifecycleController.resolveAppFilterPlan(
                "whitelist", Collections.singletonList("com.google.android.youtube"), self, true, true, builtinRu
        );
        check(!p5.useAllowedList, "strictMode forces disallowed-only mode");
        check(p5.error == null, "strictMode never fails on whitelist");
        checkEq(Collections.singletonList(self), p5.packages, "strictMode allows ZERO bypass apps");
        passed++;
    }

    public static void main(String[] args) {
        testStartupConnectAndDisconnectSerialization();
        testVpnPermissionRevoke();
        testNetworkChangePropagationAndDebounce();
        testExtractAetherUriDeepLinkAndQr();
        testUiConnectingStatePreservedAcrossPolls();
        testBroadDirectDomainValidation();
        testSupersededByConnectPreservesAtomicTunSwap();
        testExternalImportMailCredentialClearing();
        testPerAppFilterPlanBlacklistWhitelistAndStrictMode();
        System.out.println("VpnLifecycleControllerTest: " + passed + "/9 PASS");
    }
}
