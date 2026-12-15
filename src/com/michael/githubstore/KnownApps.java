package com.michael.githubstore;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Built-in database mapping well-known open-source Android package
 * names to their official GitHub repositories, so installed apps are
 * recognised automatically without the user linking anything.
 * Only mappings that are confidently correct are included; a wrong
 * mapping is worse than a missing one (unknown apps fall back to
 * automatic high-confidence search matching, then manual linking).
 */
public final class KnownApps {

    private static final Map<String, String> MAP = new HashMap<>();

    private static void put(String pkg, String repo) {
        MAP.put(pkg, repo);
    }

    static {
        // --- Stores / installers / system tools ---
        put("dev.imranr.obtainium", "ImranR98/Obtainium");
        put("org.fdroid.fdroid", "fdroid/fdroidclient");
        put("org.fdroid.basic", "fdroid/fdroidclient");
        put("com.machiav3lli.fdroid", "NeoApplications/Neo-Store");
        put("com.looker.droidify", "Droid-ify/client");
        put("org.gdroid.gdroid", "g-droid/gdroid");
        put("app.accrescent.client", "accrescent/accrescent");
        put("io.github.muntashirakon.AppManager", "MuntashirAkon/AppManager");
        put("com.machiav3lli.backup", "NeoApplications/Neo-Backup");
        put("com.stevesoltys.seedvault", "seedvault-app/seedvault");
        put("eu.thedarken.sdmse", "d4rken-org/sdmaid-se");
        put("moe.shizuku.privileged.api", "RikkaApps/Shizuku");
        put("com.topjohnwu.magisk", "topjohnwu/Magisk");
        put("me.weishu.kernelsu", "tiann/KernelSU");
        put("org.lsposed.manager", "LSPosed/LSPosed");
        put("org.samo_lego.canta", "Samolego/Canta");
        put("app.revanced.manager", "ReVanced/revanced-manager");
        put("io.github.sds100.keymapper", "sds100/KeyMapper");

        // --- Browsers ---
        put("org.mozilla.firefox", "mozilla-mobile/firefox-android");
        put("org.mozilla.firefox_beta", "mozilla-mobile/firefox-android");
        put("org.mozilla.fennec_fdroid", "mozilla-mobile/firefox-android");
        put("com.duckduckgo.mobile.android", "duckduckgo/Android");
        put("io.github.forkmaintainers.iceraven", "fork-maintainers/iceraven-browser");
        put("org.cromite.cromite", "uazo/cromite");
        put("org.bromite.bromite", "bromite/bromite");
        put("com.stoutner.privacybrowser.standard", "SorenStoutner/Privacy-Browser");

        // --- VPN / proxy / network ---
        put("com.v2ray.ang", "2dust/v2rayNG");
        put("com.github.kr328.clash", "Kr328/ClashForAndroid");
        put("com.github.metacubex.clash.meta", "MetaCubeX/ClashMetaForAndroid");
        put("com.follow.clash", "chen08209/FlClash");
        put("moe.nb4a", "MatsuriDayo/NekoBoxForAndroid");
        put("io.nekohasekai.sagernet", "SagerNet/SagerNet");
        put("com.github.shadowsocks", "shadowsocks/shadowsocks-android");
        put("app.hiddify.com", "hiddify/hiddify-app");
        put("org.amnezia.vpn", "amnezia-vpn/amnezia-client");
        put("org.amnezia.awg", "amnezia-vpn/amneziawg-android");
        put("com.wireguard.android", "WireGuard/wireguard-android");
        put("net.mullvad.mullvadvpn", "mullvad/mullvadvpn-app");
        put("ch.protonvpn.android", "ProtonVPN/android-app");
        put("com.tailscale.ipn", "tailscale/tailscale-android");
        put("org.outline.android.client", "Jigsaw-Code/outline-client");
        put("app.intra", "Jigsaw-Code/intra");
        put("org.torproject.android", "guardianproject/orbot");
        put("org.adaway", "AdAway/AdAway");
        put("com.adguard.android", "AdguardTeam/AdguardForAndroid");
        put("com.celzero.bravedns", "celzero/rethink-app");

        // --- Messaging / social ---
        put("org.thoughtcrime.securesms", "signalapp/Signal-Android");
        put("im.vector.app", "element-hq/element-android");
        put("io.element.android.x", "element-hq/element-x-android");
        put("chat.delta", "deltachat/deltachat-android");
        put("eu.siacs.conversations", "iNPUTmice/Conversations");
        put("org.briarproject.briar.android", "briar/briar");
        put("org.joinmastodon.android", "mastodon/mastodon-android");
        put("com.keylesspalace.tusky", "tuskyapp/Tusky");
        put("xyz.blueskyweb.app", "bluesky-social/social-app");
        put("com.moez.QKSMS", "moezbhatti/qksms");

        // --- Media: video / music / podcasts ---
        put("org.schabi.newpipe", "TeamNewPipe/NewPipe");
        put("com.github.libretube", "LibreTubeApp/LibreTube");
        put("com.junkfood.seal", "JunkFood02/Seal");
        put("org.videolan.vlc", "videolan/vlc-android");
        put("org.xbmc.kodi", "xbmc/xbmc");
        put("org.jellyfin.mobile", "jellyfin/jellyfin-android");
        put("org.jellyfin.androidtv", "jellyfin/jellyfin-androidtv");
        put("io.github.zyrouge.symphony", "zyrouge/symphony");
        put("com.maxrave.simpmusic", "maxrave-dev/SimpMusic");
        put("com.zionhuang.music", "z-huang/InnerTune");
        put("com.metrolist.music", "MetrolistGroup/Metrolist");
        put("code.name.monkey.retromusic", "RetroMusicPlayer/RetroMusicPlayer");
        put("org.akanework.gramophone", "AkaneTan/Gramophone");
        put("de.danoeh.antennapod", "AntennaPod/AntennaPod");
        put("au.com.shiftyjelly.pocketcasts", "Automattic/pocket-casts-android");
        put("org.y20k.transistor", "y20k/transistor");
        put("com.github.ashutoshgngwr.noice", "ashutoshgngwr/noice");

        // --- Manga / anime / reading ---
        put("app.mihon", "mihonapp/mihon");
        put("eu.kanade.tachiyomi", "tachiyomiorg/tachiyomi");
        put("eu.kanade.tachiyomi.aniyomi", "aniyomiorg/aniyomi");
        put("eu.kanade.tachiyomi.sy", "jobobby04/TachiyomiSY");
        put("eu.kanade.tachiyomi.j2k", "Jays2Kings/tachiyomiJ2K");
        put("org.koitharu.kotatsu", "KotatsuApp/Kotatsu");
        put("com.foobnix.pdf.reader", "foobnix/LibreraReader");
        put("org.wikipedia", "wikimedia/apps-android-wikipedia");
        put("com.ichi2.anki", "ankidroid/Anki-Android");

        // --- Files / sync / cloud ---
        put("me.zhanghai.android.files", "zhanghai/MaterialFiles");
        put("com.amaze.filemanager", "TeamAmaze/AmazeFileManager");
        put("com.nextcloud.client", "nextcloud/android");
        put("com.owncloud.android", "owncloud/android");
        put("com.github.catfriend1.syncthingandroid", "Catfriend1/syncthing-android");
        put("com.nutomic.syncthingandroid", "syncthing/syncthing-android");
        put("app.alextran.immich", "immich-app/immich");
        put("org.kde.kdeconnect_tp", "KDE/kdeconnect-android");

        // --- Mail ---
        put("com.fsck.k9", "thunderbird/thunderbird-android");
        put("net.thunderbird.android", "thunderbird/thunderbird-android");
        put("eu.faircode.email", "M66B/FairEmail");

        // --- Maps / location ---
        put("app.organicmaps", "organicmaps/organicmaps");
        put("net.osmand", "osmandapp/OsmAnd");
        put("net.osmand.plus", "osmandapp/OsmAnd");
        put("de.westnordost.streetcomplete", "streetcomplete/StreetComplete");
        put("com.mendhak.gpslogger", "mendhak/gpslogger");
        put("info.zamojski.soft.towercollector", "zamojski/TowerCollector");

        // --- Security / passwords ---
        put("com.beemdevelopment.aegis", "beemdevelopment/Aegis");
        put("org.shadowice.flocke.andotp", "andOTP/andOTP");
        put("com.kunzisoft.keepass.libre", "Kunzisoft/KeePassDX");
        put("com.x8bit.bitwarden", "bitwarden/mobile");
        put("org.sufficientlysecure.keychain", "open-keychain/open-keychain");
        put("de.markusfisch.android.binaryeye", "markusfisch/BinaryEye");
        put("com.google.zxing.client.android", "zxing/zxing");

        // --- Terminal / dev ---
        put("com.termux", "termux/termux-app");
        put("com.termux.api", "termux/termux-api");
        put("com.termux.boot", "termux/termux-boot");
        put("com.termux.widget", "termux/termux-widget");
        put("com.termux.styling", "termux/termux-styling");
        put("com.termux.tasker", "termux/termux-tasker");
        put("com.termux.float", "termux/termux-float");
        put("org.connectbot", "connectbot/connectbot");
        put("jackpal.androidterm", "jackpal/Android-Terminal-Emulator");

        // --- Keyboards / input ---
        put("dev.patrickgold.florisboard", "florisboard/florisboard");
        put("helium314.keyboard", "Helium314/HeliBoard");
        put("org.dslul.openboard.inputmethod.latin", "dslul/openboard");
        put("com.menny.android.anysoftkeyboard", "AnySoftKeyboard/AnySoftKeyboard");

        // --- Weather / misc tools ---
        put("org.breezyweather", "breezy-weather/breezy-weather");
        put("org.tasks", "tasks/tasks");
        put("org.totschnig.myexpenses", "mtotschnig/MyExpenses");
        put("com.money.manager.ex", "moneymanagerex/android-money-manager-ex");
        put("org.gnucash.android", "gnucash/gnucash-android");
        put("com.github.axet.callrecorder", "axet/android-call-recorder");
        put("org.jitsi.meet", "jitsi/jitsi-meet");
        put("app.grapheneos.camera", "GrapheneOS/Camera");

        // --- Fossify suite ---
        put("org.fossify.gallery", "FossifyOrg/Gallery");
        put("org.fossify.calendar", "FossifyOrg/Calendar");
        put("org.fossify.clock", "FossifyOrg/Clock");
        put("org.fossify.contacts", "FossifyOrg/Contacts");
        put("org.fossify.messages", "FossifyOrg/Messages");
        put("org.fossify.phone", "FossifyOrg/Phone");
        put("org.fossify.notes", "FossifyOrg/Notes");
        put("org.fossify.filemanager", "FossifyOrg/File-Manager");
        put("org.fossify.voicerecorder", "FossifyOrg/Voice-Recorder");
        put("org.fossify.musicplayer", "FossifyOrg/Music-Player");
        put("org.fossify.keyboard", "FossifyOrg/Keyboard");
        put("org.fossify.launcher", "FossifyOrg/Launcher");
        put("org.fossify.paint", "FossifyOrg/Paint");
        put("org.fossify.camera", "FossifyOrg/Camera");
        put("org.fossify.calculator", "FossifyOrg/Calculator");
        put("org.fossify.flashlight", "FossifyOrg/Flashlight");

        // --- Simple Mobile Tools (predecessors of Fossify) ---
        put("com.simplemobiletools.gallery.pro", "SimpleMobileTools/Simple-Gallery");
        put("com.simplemobiletools.calendar.pro", "SimpleMobileTools/Simple-Calendar");
        put("com.simplemobiletools.clock", "SimpleMobileTools/Simple-Clock");
        put("com.simplemobiletools.contacts.pro", "SimpleMobileTools/Simple-Contacts");
        put("com.simplemobiletools.smsmessenger", "SimpleMobileTools/Simple-SMS-Messenger");
        put("com.simplemobiletools.dialer", "SimpleMobileTools/Simple-Dialer");
        put("com.simplemobiletools.notes.pro", "SimpleMobileTools/Simple-Notes");
        put("com.simplemobiletools.filemanager.pro", "SimpleMobileTools/Simple-File-Manager");
        put("com.simplemobiletools.voicerecorder", "SimpleMobileTools/Simple-Voice-Recorder");
        put("com.simplemobiletools.musicplayer", "SimpleMobileTools/Simple-Music-Player");
        put("com.simplemobiletools.keyboard", "SimpleMobileTools/Simple-Keyboard");
        put("com.simplemobiletools.camera", "SimpleMobileTools/Simple-Camera");
        put("com.simplemobiletools.calculator", "SimpleMobileTools/Simple-Calculator");
        put("com.simplemobiletools.flashlight", "SimpleMobileTools/Simple-Flashlight");
        put("com.simplemobiletools.draw.pro", "SimpleMobileTools/Simple-Draw");
        put("com.simplemobiletools.applauncher", "SimpleMobileTools/Simple-App-Launcher");
    }

    private KnownApps() {
    }

    /** Official GitHub repo ("owner/repo") for a package, or "" if unknown. */
    public static String repoFor(String packageName) {
        if (packageName == null) return "";
        String repo = MAP.get(packageName);
        return repo == null ? "" : repo;
    }

    public static int size() {
        return MAP.size();
    }

    /** True when this repo is a known official repo in the database. */
    private static java.util.Set<String> verifiedSet;
    public static boolean isVerifiedRepo(String fullName) {
        if (fullName == null) return false;
        if (verifiedSet == null) {
            verifiedSet = new java.util.HashSet<>();
            for (String repo : MAP.values()) {
                verifiedSet.add(repo.toLowerCase(java.util.Locale.US));
            }
        }
        return verifiedSet.contains(fullName.trim().toLowerCase(java.util.Locale.US));
    }

    /** All distinct known repos (for discovery / surprise / recommendations). */
    public static List<String> allRepos() {
        Set<String> seen = new HashSet<>();
        List<String> out = new ArrayList<>();
        for (String repo : MAP.values()) {
            if (seen.add(repo.toLowerCase())) out.add(repo);
        }
        java.util.Collections.sort(out, String.CASE_INSENSITIVE_ORDER);
        return out;
    }
}
