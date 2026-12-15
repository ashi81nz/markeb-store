package com.michael.githubstore;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * IntelDiscovery — local, heuristic discovery & analysis helpers for Markeb Store.
 *
 * Pure Java (minSdk 21 safe: no java.time, no streams/lambdas), no AndroidX,
 * no network, no logging, no secrets. Every public method is null-safe.
 * All scores are explainable heuristics computed only from the metadata
 * already present on {@link GitHubApi.Repo} / {@link GitHubApi.User} /
 * {@link GitHubApi.Issue} — they are estimates, not guarantees.
 *
 * Supports discovery / AI-analysis ideas 1-20, 71-80, 88, 99-100:
 * repo intelligence, abandonment risk, developer quality, Persian/English
 * semantic search, feature filters, commercial-app alternatives, use-case
 * queries, hidden gems / trending / new projects, similarity, changelog and
 * issue classification, license explanation, docs quality, decision ranking,
 * trust components, and local code / crash explainers.
 */
public final class IntelDiscovery {

    private IntelDiscovery() {}

    // =====================================================================
    // Small safe helpers
    // =====================================================================

    private static String s(String v) { return v == null ? "" : v; }
    private static String low(String v) { return s(v).toLowerCase(Locale.US); }
    private static boolean blank(String v) { return s(v).trim().isEmpty(); }
    private static int clamp(int v) { return v < 0 ? 0 : (v > 100 ? 100 : v); }
    private static int clamp(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

    /** Log-scaled 0..max points for a count (stars, forks, followers...). */
    private static int logPts(long value, double fullAtLog10, int max) {
        if (value <= 0) return 0;
        double p = Math.log10(value + 1.0) / fullAtLog10;
        if (p > 1.0) p = 1.0;
        return (int) Math.round(p * max);
    }

    /** Parse a GitHub ISO timestamp ("2024-05-01T12:00:00Z") to epoch ms, or -1. */
    private static long parseDate(String iso) {
        if (blank(iso)) return -1L;
        String[] patterns = {"yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss",
                "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd"};
        for (String pat : patterns) {
            try {
                SimpleDateFormat f = new SimpleDateFormat(pat, Locale.US);
                f.setTimeZone(TimeZone.getTimeZone("UTC"));
                f.setLenient(false);
                Date d = f.parse(iso.trim());
                if (d != null) return d.getTime();
            } catch (Exception ignored) { /* try next pattern */ }
        }
        return -1L;
    }

    /** Whole days since an ISO date; -1 when unknown. Never negative. */
    private static long daysSince(String iso) {
        long t = parseDate(iso);
        if (t < 0) return -1L;
        long diff = System.currentTimeMillis() - t;
        return diff <= 0 ? 0 : diff / 86400000L;
    }

    private static long ageDays(GitHubApi.Repo r) { return r == null ? -1 : daysSince(r.createdAt); }
    private static long pushDays(GitHubApi.Repo r) {
        if (r == null) return -1;
        long p = daysSince(r.pushedAt);
        return p >= 0 ? p : daysSince(r.updatedAt);
    }

    private static boolean hasAny(String haystackLower, String... needles) {
        for (String n : needles) if (n != null && haystackLower.contains(n)) return true;
        return false;
    }

    /** Split comma-joined topics/labels (GitHubApi stores them comma-joined). */
    private static List<String> splitCsv(String csv) {
        List<String> out = new ArrayList<>();
        if (blank(csv)) return out;
        for (String part : csv.split("[,;]")) {
            String t = part.trim().toLowerCase(Locale.US);
            if (!t.isEmpty() && !out.contains(t)) out.add(t);
        }
        return out;
    }

    private static final Set<String> STOP = new HashSet<>(Arrays.asList(
            "the", "a", "an", "and", "or", "for", "with", "without", "app", "apps",
            "application", "android", "best", "good", "free", "open", "source",
            "i", "want", "need", "me", "my", "please", "that", "this", "to", "of",
            "in", "on", "is", "it", "very", "really", "some", "any"));

    /** Lowercase word tokens (latin + digits), stopwords removed, length >= 3. */
    private static Set<String> tokens(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (blank(text)) return out;
        for (String w : low(text).split("[^a-z0-9+#]+")) {
            if (w.length() >= 3 && !STOP.contains(w)) out.add(w);
        }
        return out;
    }

    private static String repoText(GitHubApi.Repo r) {
        if (r == null) return "";
        return low(s(r.fullName) + " " + s(r.description) + " " + s(r.topics)
                + " " + s(r.language) + " " + s(r.homepage));
    }

    private static String fmt(long n) {
        if (n >= 1000000) return String.format(Locale.US, "%.1fM", n / 1000000.0);
        if (n >= 1000) return String.format(Locale.US, "%.1fk", n / 1000.0);
        return String.valueOf(n);
    }

    // =====================================================================
    // 1) Repo intelligence score + reasons
    // =====================================================================

    /**
     * Overall 0-100 health/quality estimate from public metadata:
     * popularity, activity recency, maturity, community ratios and
     * documentation signals (description / topics / license / homepage).
     */
    public static int repoIntelligenceScore(GitHubApi.Repo r) {
        if (r == null) return 0;
        int score = 0;

        // Popularity (max 30): stars dominate, forks/watchers support.
        score += logPts(r.stars, 4.7, 18);          // ~50k stars = full
        score += logPts(r.forks, 3.7, 7);           // ~5k forks = full
        score += logPts(r.watchers, 3.0, 5);        // ~1k watchers = full

        // Activity (max 25): recent push is the strongest health signal.
        long push = pushDays(r);
        if (push >= 0) {
            if (push <= 7) score += 25;
            else if (push <= 30) score += 22;
            else if (push <= 90) score += 18;
            else if (push <= 180) score += 13;
            else if (push <= 365) score += 8;
            else if (push <= 730) score += 4;
        }

        // Maturity (max 10): survived some time, but brand-new is not punished hard.
        long age = ageDays(r);
        if (age >= 730) score += 10;
        else if (age >= 365) score += 9;
        else if (age >= 180) score += 7;
        else if (age >= 90) score += 5;
        else if (age >= 30) score += 3;
        else if (age >= 0) score += 1;

        // Community ratios (max 15).
        if (r.stars > 0) {
            double forkRatio = (double) r.forks / (double) r.stars;
            if (forkRatio >= 0.05 && forkRatio <= 0.60) score += 8;   // healthy fork interest
            else if (forkRatio > 0) score += 4;
            double issueRatio = (double) r.openIssues / (double) Math.max(1, r.stars);
            if (r.openIssues == 0) score += 5;
            else if (issueRatio <= 0.01) score += 7;
            else if (issueRatio <= 0.03) score += 5;
            else if (issueRatio <= 0.08) score += 3;
            else score += 1;
        } else if (r.openIssues == 0) {
            score += 3;
        }

        // Presentation / transparency (max 20).
        int descLen = s(r.description).trim().length();
        if (descLen >= 80) score += 6;
        else if (descLen >= 30) score += 4;
        else if (descLen > 0) score += 2;
        int topicCount = splitCsv(r.topics).size();
        if (topicCount >= 5) score += 5;
        else if (topicCount >= 3) score += 4;
        else if (topicCount >= 1) score += 2;
        if (!blank(r.license) && !"none".equalsIgnoreCase(r.license.trim())
                && !"noassertion".equalsIgnoreCase(r.license.trim())) score += 5;
        if (!blank(r.homepage)) score += 2;
        if (!blank(r.language)) score += 2;

        if (r.archived) score = Math.min(score, 25); // archived = read-only, cap hard
        return clamp(score);
    }

    /** Human-readable reasons behind {@link #repoIntelligenceScore}. */
    public static String intelligenceReasons(GitHubApi.Repo r, boolean fa) {
        if (r == null) return fa ? "اطلاعاتی از این مخزن در دست نیست." : "No repository data available.";
        StringBuilder b = new StringBuilder();
        b.append(fa ? "امتیاز هوشمندی: " : "Intelligence score: ")
         .append(repoIntelligenceScore(r)).append("/100\n");
        if (r.archived) b.append(fa ? "• مخزن آرشیو شده است (فقط خواندنی) — امتیاز محدود شد.\n"
                                    : "• Repository is archived (read-only) — score capped.\n");
        b.append(fa ? "• محبوبیت: " : "• Popularity: ")
         .append(fmt(r.stars)).append(fa ? " ستاره، " : " stars, ")
         .append(fmt(r.forks)).append(fa ? " فورک، " : " forks, ")
         .append(fmt(r.watchers)).append(fa ? " دنبال‌کننده.\n" : " watchers.\n");
        long push = pushDays(r);
        if (push >= 0) b.append(fa ? "• آخرین فعالیت: " + push + " روز پیش"
                                   : "• Last activity: " + push + " day(s) ago")
                        .append(push <= 90 ? (fa ? " (فعال)\n" : " (active)\n")
                                           : (fa ? " (کم‌فعالیت)\n" : " (quiet)\n"));
        else b.append(fa ? "• تاریخ آخرین فعالیت مشخص نیست.\n" : "• Last activity date unknown.\n");
        long age = ageDays(r);
        if (age >= 0) b.append(fa ? "• قدمت پروژه: حدود " + Math.max(0, age / 30) + " ماه.\n"
                                  : "• Project age: about " + Math.max(0, age / 30) + " month(s).\n");
        if (r.stars > 0) {
            b.append(fa ? "• نسبت فورک به ستاره: " : "• Fork/star ratio: ")
             .append(String.format(Locale.US, "%.0f%%", 100.0 * r.forks / Math.max(1, r.stars)))
             .append(fa ? "؛ ایشوهای باز: " : "; open issues: ").append(r.openIssues).append("\n");
        }
        b.append(fa ? "• توضیحات: " : "• Description: ")
         .append(blank(r.description) ? (fa ? "ندارد" : "missing")
                 : (s(r.description).trim().length() >= 30 ? (fa ? "کامل" : "detailed") : (fa ? "کوتاه" : "short")))
         .append(fa ? "؛ تاپیک‌ها: " : "; topics: ").append(splitCsv(r.topics).size())
         .append(fa ? "؛ لایسنس: " : "; license: ")
         .append(blank(r.license) ? (fa ? "نامشخص" : "unknown") : r.license)
         .append(fa ? "؛ وب‌سایت: " : "; homepage: ")
         .append(blank(r.homepage) ? (fa ? "ندارد" : "none") : (fa ? "دارد" : "yes"))
         .append("\n");
        b.append(fa ? "این امتیاز یک برآورد محلی از روی اطلاعات عمومی گیت‌هاب است، نه تضمین کیفیت."
                    : "This is a local estimate from public GitHub metadata, not a quality guarantee.");
        return b.toString();
    }

    // =====================================================================
    // 2) Abandonment risk
    // =====================================================================

    /** 0 = actively maintained, 100 = almost certainly abandoned/archived. */
    public static int abandonmentRisk(GitHubApi.Repo r) {
        if (r == null) return 50;
        if (r.archived) return 100;
        int risk = 0;
        long push = pushDays(r);
        if (push < 0) risk += 25;
        else if (push <= 30) risk += 2;
        else if (push <= 90) risk += 10;
        else if (push <= 180) risk += 25;
        else if (push <= 365) risk += 45;
        else if (push <= 730) risk += 65;
        else if (push <= 1095) risk += 80;
        else risk += 92;

        // A big open-issue pile with no recent push suggests nobody triages.
        if (r.openIssues >= 200) risk += 8;
        else if (r.openIssues >= 50) risk += 5;
        else if (r.openIssues >= 10 && push > 180) risk += 4;

        // Tiny, old, unnoticed projects fade quietly.
        long age = ageDays(r);
        if (age > 365 && r.stars < 10) risk += 8;
        else if (age > 730 && r.stars < 100) risk += 4;
        if (blank(r.description) && splitCsv(r.topics).isEmpty()) risk += 3;
        // Popular projects are more likely to be forked/revived even if quiet.
        if (r.stars >= 10000) risk -= 10;
        else if (r.stars >= 1000) risk -= 5;
        return clamp(risk);
    }

    public static String abandonmentReasons(GitHubApi.Repo r, boolean fa) {
        if (r == null) return fa ? "اطلاعاتی در دست نیست." : "No data available.";
        int risk = abandonmentRisk(r);
        StringBuilder b = new StringBuilder();
        b.append(fa ? "ریسک رها شدن پروژه: " : "Abandonment risk: ").append(risk).append("/100 — ");
        b.append(risk >= 80 ? (fa ? "خیلی بالا" : "very high")
                : risk >= 55 ? (fa ? "بالا" : "high")
                : risk >= 30 ? (fa ? "متوسط" : "medium")
                : (fa ? "پایین" : "low")).append("\n");
        if (r.archived) {
            b.append(fa ? "• مخزن رسماً آرشیو شده؛ توسعه متوقف است و فقط خواندنی است.\n"
                        : "• The repository is officially archived; development has stopped.\n");
            return b.toString().trim();
        }
        long push = pushDays(r);
        if (push >= 0) b.append(fa ? "• آخرین کامیت/به‌روزرسانی: " + push + " روز پیش.\n"
                                   : "• Last push/update: " + push + " day(s) ago.\n");
        else b.append(fa ? "• تاریخ آخرین فعالیت مشخص نیست.\n" : "• Last activity date is unknown.\n");
        b.append(fa ? "• ایشوهای باز: " + r.openIssues + "؛ ستاره‌ها: " + fmt(r.stars) + ".\n"
                    : "• Open issues: " + r.openIssues + "; stars: " + fmt(r.stars) + ".\n");
        if (risk >= 55) b.append(fa ? "پیشنهاد: قبل از نصب، دنبال فورک فعال‌تر یا جایگزین بگرد."
                                    : "Tip: look for an active fork or an alternative before installing.");
        else if (risk >= 30) b.append(fa ? "پیشنهاد: تاریخ آخرین ریلیز را هم بررسی کن."
                                         : "Tip: also check the date of the latest release.");
        else b.append(fa ? "نشانه‌ای از رها شدن دیده نمی‌شود." : "No signs of abandonment.");
        return b.toString();
    }

    // =====================================================================
    // 3) Developer quality
    // =====================================================================

    /** 0-100 estimate of a developer/org from their repos + profile. */
    public static int developerQualityScore(List<GitHubApi.Repo> reposOfDev, GitHubApi.User user) {
        List<GitHubApi.Repo> repos = reposOfDev == null ? Collections.<GitHubApi.Repo>emptyList() : reposOfDev;
        int score = 0;

        long totalStars = 0, totalForks = 0;
        int active = 0, licensed = 0, described = 0, archived = 0, counted = 0;
        long bestStars = 0;
        for (GitHubApi.Repo r : repos) {
            if (r == null) continue;
            counted++;
            totalStars += Math.max(0, r.stars);
            totalForks += Math.max(0, r.forks);
            bestStars = Math.max(bestStars, r.stars);
            long p = pushDays(r);
            if (p >= 0 && p <= 180 && !r.archived) active++;
            if (!blank(r.license)) licensed++;
            if (s(r.description).trim().length() >= 20) described++;
            if (r.archived) archived++;
        }

        score += logPts(totalStars, 4.7, 25);
        score += logPts(bestStars, 4.3, 10);
        score += logPts(totalForks, 3.7, 8);
        if (counted > 0) {
            score += (int) Math.round(20.0 * active / counted);      // still shipping
            score += (int) Math.round(10.0 * licensed / counted);    // licenses present
            score += (int) Math.round(7.0 * described / counted);    // documented repos
            if (archived == counted) score -= 10;
        }

        if (user != null) {
            score += logPts(user.followers, 4.0, 10);
            if (!blank(user.bio)) score += 3;
            if (!blank(user.blog)) score += 2;
            if (!blank(user.company) || "Organization".equalsIgnoreCase(s(user.type))) score += 2;
            long acctAge = daysSince(user.createdAt);
            if (acctAge >= 1095) score += 3;
            else if (acctAge >= 365) score += 2;
            else if (acctAge >= 0) score += 1;
            if (user.publicRepos >= 10) score += 0; // volume alone is not quality
        }
        return clamp(score);
    }

    public static String developerQualityReasons(List<GitHubApi.Repo> reposOfDev,
                                                 GitHubApi.User user, boolean fa) {
        List<GitHubApi.Repo> repos = reposOfDev == null ? Collections.<GitHubApi.Repo>emptyList() : reposOfDev;
        long totalStars = 0; int active = 0, licensed = 0, counted = 0;
        for (GitHubApi.Repo r : repos) {
            if (r == null) continue;
            counted++; totalStars += Math.max(0, r.stars);
            long p = pushDays(r);
            if (p >= 0 && p <= 180 && !r.archived) active++;
            if (!blank(r.license)) licensed++;
        }
        StringBuilder b = new StringBuilder();
        b.append(fa ? "امتیاز کیفیت توسعه‌دهنده: " : "Developer quality score: ")
         .append(developerQualityScore(repos, user)).append("/100\n");
        if (user != null && !blank(user.login))
            b.append(fa ? "• حساب: " : "• Account: ").append(user.login)
             .append(" (").append(blank(user.type) ? "User" : user.type).append(")")
             .append(fa ? "؛ دنبال‌کننده: " : "; followers: ").append(fmt(user.followers)).append("\n");
        b.append(fa ? "• مخزن‌های بررسی‌شده: " + counted + "؛ مجموع ستاره: " + fmt(totalStars) + "\n"
                    : "• Repos examined: " + counted + "; total stars: " + fmt(totalStars) + "\n");
        if (counted > 0)
            b.append(fa ? "• فعال در ۶ ماه اخیر: " + active + " از " + counted
                          + "؛ دارای لایسنس: " + licensed + " از " + counted + "\n"
                        : "• Active in last 6 months: " + active + " of " + counted
                          + "; licensed: " + licensed + " of " + counted + "\n");
        b.append(fa ? "برآورد محلی از روی اطلاعات عمومی است؛ سابقه واقعی را در پروفایل گیت‌هاب ببین."
                    : "Local estimate from public data; check the GitHub profile for the full history.");
        return b.toString();
    }

    // =====================================================================
    // 4) Semantic query expansion (Persian + English)
    // =====================================================================

    /** Concept table: triggers (fa/en, lowercase) -> English search keywords. */
    private static final String[][] CONCEPTS = {
        {"دانلود منیجر|دانلودمنیجر|download manager|downloader|دانلودر", "download manager downloader"},
        {"دانلود|download", "download"},
        {"آفلاین|افلاین|offline|بدون اینترنت|بدون نت", "offline"},
        {"بدون تبلیغات|بدون تبلیغ|no ads|ad-free|adfree|ad free|حذف تبلیغات", "ad-free no-ads"},
        {"موسیقی|موزیک|music|آهنگ|پخش موسیقی|موزیک پلیر|music player", "music player audio"},
        {"پادکست|podcast", "podcast player"},
        {"ویرایش عکس|ادیت عکس|photo editor|image editor|ویرایشگر عکس", "photo editor image"},
        {"گالری|gallery|عکس|photo", "gallery photo"},
        {"فایل منیجر|مدیریت فایل|file manager|فایل", "file manager explorer"},
        {"امنیت|security|آنتی ویروس|antivirus|ضد ویروس", "security antivirus"},
        {"حریم خصوصی|privacy|خصوصی|بدون ردیاب|no tracker|ضد ردیابی", "privacy tracker blocker"},
        {"بازی|game|گیم", "game"},
        {"یادداشت|نوت|note|notes|دفترچه", "notes note-taking"},
        {"مرورگر|browser|وب گردی", "browser webview"},
        {"vpn|وی پی ان|فیلترشکن|پروکسی|proxy", "vpn proxy client"},
        {"ترجمه|مترجم|translate|translator|دیکشنری|dictionary|لغت", "translator dictionary"},
        {"دانشگاه|university|دانشجو|student|درس|مطالعه|study", "study student notes pdf"},
        {"مسافرت|سفر|travel|نقشه|map|maps|مسیریابی|navigation", "travel maps navigation offline"},
        {"ویدیو|فیلم|video|پخش ویدیو|video player|تماشا", "video player streaming"},
        {"یوتیوب|youtube", "youtube client player"},
        {"پیام رسان|پیام‌رسان|چت|messenger|chat|تلگرام|واتساپ", "messenger chat client"},
        {"ایمیل|email|mail|جیمیل", "email client mail"},
        {"تقویم|calendar|برنامه ریزی|یادآوری|reminder|کارها|todo|وظایف", "calendar todo reminder tasks"},
        {"رمز عبور|پسورد|password manager|مدیریت رمز", "password manager vault"},
        {"احراز هویت|authenticator|کد تایید|otp|2fa", "authenticator otp totp"},
        {"پشتیبان|بکاپ|backup|همگام سازی|sync|ابری|cloud", "backup sync cloud"},
        {"کتاب|ایبوک|ebook|کتابخوان|pdf|پی دی اف|مطالعه کتاب", "ebook reader pdf"},
        {"خبر|اخبار|news|rss|فید|feed reader", "news rss reader feed"},
        {"آب و هوا|weather|هواشناسی", "weather forecast"},
        {"ماشین حساب|calculator|حساب", "calculator"},
        {"ضبط صدا|voice recorder|ریکوردر|ضبط", "voice recorder audio"},
        {"اسکنر|scanner|اسکن|ocr", "scanner ocr document"},
        {"لانچر|launcher|هوم اسکرین|صفحه اصلی", "launcher home screen"},
        {"کیبورد|keyboard|صفحه کلید", "keyboard input method"},
        {"والپیپر|wallpaper|پس زمینه|تصویر زمینه", "wallpaper"},
        {"تم|theme|آیکون پک|icon pack|شخصی سازی|customize", "theme icon pack customization"},
        {"ترمینال|terminal|خط فرمان|ssh|لینوکس|linux", "terminal ssh linux"},
        {"کدنویسی|برنامه نویسی|code editor|ویرایشگر کد|ide|گیت|git", "code editor git ide"},
        {"بدون روت|no root|بدون نیاز به روت|non-root", "no-root"},
        {"روت|root|مجیسک|magisk", "root magisk module"},
        {"سبک|کم حجم|lightweight|سریع|fast|minimal|مینیمال", "lightweight minimal fast"},
        {"فارسی|persian|farsi|راست چین|rtl", "persian farsi rtl"},
        {"متن باز|اپن سورس|open source|متن‌باز", "open-source foss"},
        {"تبدیل|converter|کانورتر|convert", "converter convert"},
        {"اشتراک فایل|ارسال فایل|file sharing|share files|انتقال فایل", "file sharing transfer"},
        {"هات اسپات|hotspot|وای فای|wifi|اینترنت", "wifi network tools"},
        {"باتری|battery|بهینه سازی|optimizer|پاکسازی|cleaner|کش", "battery optimizer cleaner"},
        {"ورزش|fitness|سلامت|health|قدم شمار|pedometer", "fitness health tracker"},
        {"خرید|shopping|فروشگاه|store", "shopping store client"},
        {"هوش مصنوعی|ai|چت بات|chatbot|llm|مدل زبانی", "ai chatbot llm client"},
        {"تورنت|torrent|مگنت", "torrent client downloader"},
        {"استریم|streaming|پخش زنده|live", "streaming live player"},
        {"عکاسی|دوربین|camera", "camera photography"},
        {"ساعت|alarm|زنگ|تایمر|timer|کرنومتر", "alarm clock timer"},
        {"مالی|finance|حسابداری|هزینه|expense|بودجه|budget", "finance expense budget tracker"},
        {"رمزنگاری|encryption|رمز گذاری|encrypt", "encryption secure vault"},
    };

    /** Expand free text (fa/en) into deduplicated English keywords. */
    private static List<String> expandKeywords(String userText) {
        String text = low(userText);
        LinkedHashSet<String> words = new LinkedHashSet<>();
        // Longest/most specific concepts are listed first; once a concept hits,
        // its keywords win and generic ones still add a little context.
        for (String[] concept : CONCEPTS) {
            for (String trigger : concept[0].split("\\|")) {
                if (!trigger.isEmpty() && text.contains(trigger)) {
                    for (String w : concept[1].split(" ")) words.add(w);
                    break;
                }
            }
        }
        // Keep the user's own meaningful latin words too (brand/feature names).
        for (String w : tokens(userText)) {
            if (words.size() >= 14) break;
            words.add(w);
        }
        return new ArrayList<>(words);
    }

    /**
     * Turn a natural request (Persian or English) into a GitHub search query,
     * e.g. «دانلود منیجر آفلاین بدون تبلیغات» ->
     * "download manager downloader offline ad-free no-ads android archived:false stars:>10".
     */
    public static String semanticQuery(String userText) {
        List<String> words = expandKeywords(userText);
        StringBuilder q = new StringBuilder();
        for (String w : words) {
            if (q.length() > 0) q.append(' ');
            q.append(w);
            if (q.length() > 180) break;
        }
        if (!words.contains("android")) q.append(q.length() == 0 ? "android" : " android");
        q.append(" archived:false stars:>10");
        String out = q.toString().trim();
        return out.length() > 256 ? out.substring(0, 256).trim() : out;
    }

    /** 0-100: how well a repo matches a free-text need (name/desc/topics/language). */
    public static int semanticMatchScore(GitHubApi.Repo r, String needsText) {
        if (r == null || blank(needsText)) return 0;
        Set<String> need = new LinkedHashSet<>(expandKeywords(needsText));
        if (need.isEmpty()) return 0;
        String hay = repoText(r);
        int hit = 0;
        for (String w : need) if (hay.contains(w)) hit++;
        int score = (int) Math.round(100.0 * hit / need.size());
        // Exact phrase in the name is a strong signal.
        if (low(r.fullName).contains(low(needsText).trim().replace(' ', '-'))) score += 10;
        return clamp(score);
    }

    // =====================================================================
    // 5) Feature-filter query
    // =====================================================================

    /**
     * Build a search query from a base need plus feature toggles.
     * language may be null/"" (e.g. "Kotlin"); minStars <= 0 means no floor.
     */
    public static String featureQuery(String base, boolean offline, boolean noAds,
                                      boolean noRoot, boolean persian,
                                      String language, long minStars) {
        LinkedHashSet<String> words = new LinkedHashSet<>(expandKeywords(base));
        if (offline) words.add("offline");
        if (noAds) { words.add("ad-free"); words.add("no-ads"); }
        if (noRoot) words.add("no-root");
        if (persian) { words.add("persian"); words.add("farsi"); }
        words.add("android");
        StringBuilder q = new StringBuilder();
        for (String w : words) {
            if (q.length() > 0) q.append(' ');
            q.append(w);
            if (q.length() > 170) break;
        }
        q.append(" archived:false");
        if (!blank(language)) {
            String lang = language.trim().replaceAll("[^A-Za-z+#]", "");
            if (!lang.isEmpty()) q.append(" language:").append(lang);
        }
        if (minStars > 0) q.append(" stars:>=").append(minStars);
        else q.append(" stars:>10");
        String out = q.toString().trim();
        return out.length() > 256 ? out.substring(0, 256).trim() : out;
    }

    // =====================================================================
    // 6) Alternatives to commercial apps
    // =====================================================================

    /** Known commercial app -> open-source search keywords (category terms). */
    private static final String[][] ALTERNATIVES = {
        {"idm|internet download manager", "download manager downloader android"},
        {"spotify", "music player streaming android subsonic"},
        {"nova launcher|nova", "launcher home screen android"},
        {"whatsapp", "messenger chat encrypted android signal matrix"},
        {"telegram", "telegram client android messenger"},
        {"chrome|google chrome", "browser android chromium privacy"},
        {"youtube", "youtube client player android newpipe"},
        {"netflix", "video streaming player android jellyfin"},
        {"photoshop", "photo editor image android"},
        {"office|microsoft office|word|excel|powerpoint", "office document editor android libreoffice"},
        {"zoom|google meet|teams", "video conferencing calls android jitsi"},
        {"twitter|x|توییتر", "twitter client android mastodon fediverse"},
        {"instagram|اینستاگرام", "instagram client android pixelfed"},
        {"gmail|outlook", "email client android mail"},
        {"google maps|maps|نقشه گوگل", "maps navigation offline android openstreetmap"},
        {"google drive|drive", "cloud storage sync android nextcloud"},
        {"dropbox", "cloud storage sync android nextcloud syncthing"},
        {"notion", "notes wiki knowledge android obsidian"},
        {"todoist", "todo tasks reminder android"},
        {"vlc", "video player media android"},
        {"google photos|photos", "gallery photo backup android immich"},
        {"google keep|keep", "notes android"},
        {"1password|lastpass|bitwarden", "password manager android vault"},
        {"google authenticator|authy", "authenticator otp totp android"},
        {"adobe reader|acrobat", "pdf reader android"},
        {"winrar|winzip|rar", "archive extractor zip android"},
        {"es file explorer|solid explorer", "file manager explorer android"},
        {"swiftkey|gboard", "keyboard android input method"},
        {"shazam", "music recognition android"},
        {"truecaller", "caller id spam blocker android"},
        {"clean master|ccleaner", "cleaner optimizer android cache"},
        {"cam scanner|camscanner", "document scanner ocr android"},
        {"duolingo", "language learning android flashcards anki"},
        {"kindle", "ebook reader android epub"},
        {"pocket|instapaper", "read later rss reader android"},
        {"evernote|onenote", "notes notebook android"},
        {"discord", "chat voice community android matrix"},
        {"reddit", "reddit client android lemmy"},
        {"tiktok", "short video client android"},
        {"facebook", "social client android fediverse"},
        {"google translate|translate", "translator dictionary offline android"},
        {"samsung health|google fit|fitbit", "fitness health tracker android"},
        {"weather channel|accuweather", "weather forecast android"},
        {"calculator", "calculator android"},
        {"voice recorder", "voice recorder android"},
        {"vpn|expressvpn|nordvpn", "vpn client android wireguard openvpn"},
        {"antivirus|avast|norton", "antivirus security android"},
        {"utorrent|bittorrent", "torrent client android"},
        {"audible", "audiobook player android"},
        {"twitch", "twitch client streaming android"},
    };

    /**
     * Search queries for open-source alternatives to a commercial app.
     * Always returns at least one query; unknown names fall back to a
     * generic "open source alternative" search.
     */
    public static String[] alternativesFor(String commercialName) {
        String name = low(commercialName).trim();
        String category = null;
        if (!name.isEmpty()) {
            for (String[] row : ALTERNATIVES) {
                for (String alias : row[0].split("\\|")) {
                    // Exact match always; substring only for aliases long enough
                    // to avoid false hits (e.g. "box" must not match alias "x").
                    if (name.equals(alias)
                            || (alias.length() >= 4 && name.contains(alias))
                            || (name.length() >= 4 && alias.contains(name))) {
                        category = row[1];
                        break;
                    }
                }
                if (category != null) break;
            }
        }
        if (category == null) {
            String clean = name.replaceAll("[^a-z0-9 ]", " ").trim();
            String base = clean.isEmpty() ? "android app" : clean;
            return new String[]{
                    base + " open source alternative android archived:false stars:>50",
                    base + " foss android archived:false stars:>10",
                    semanticQuery(commercialName)};
        }
        return new String[]{
                category + " archived:false stars:>100",
                category + " open-source foss archived:false stars:>10",
                category + " topic:android archived:false"};
    }

    // =====================================================================
    // 7) Use-case queries
    // =====================================================================

    /** Ready-made query for a life use-case key (en/fa synonyms accepted). */
    public static String useCaseQuery(String useCaseKey) {
        String k = low(useCaseKey).trim();
        if (hasAny(k, "university", "دانشگاه", "student", "دانشجو", "study", "درس"))
            return "notes pdf scanner flashcards study android archived:false stars:>50";
        if (hasAny(k, "travel", "سفر", "مسافرت", "trip"))
            return "offline maps navigation translator travel android archived:false stars:>50";
        if (hasAny(k, "file", "فایل", "files", "storage"))
            return "file manager explorer transfer backup android archived:false stars:>50";
        if (hasAny(k, "security", "امنیت", "antivirus"))
            return "security antivirus firewall password manager android archived:false stars:>50";
        if (hasAny(k, "privacy", "حریم", "خصوصی", "tracker"))
            return "privacy tracker blocker ad-free foss android archived:false stars:>50";
        if (hasAny(k, "download", "دانلود"))
            return "download manager downloader torrent android archived:false stars:>50";
        if (hasAny(k, "game", "بازی", "gaming"))
            return "game emulator android archived:false stars:>50";
        if (hasAny(k, "coding", "کد", "برنامه نویسی", "developer", "dev"))
            return "code editor git terminal ssh android archived:false stars:>50";
        if (hasAny(k, "phone", "گوشی", "موبایل", "daily", "روزمره"))
            return "launcher keyboard gallery notes weather android archived:false stars:>100";
        if (hasAny(k, "music", "موسیقی", "موزیک"))
            return "music player offline ad-free android archived:false stars:>50";
        if (hasAny(k, "photo", "عکس", "camera", "دوربین"))
            return "camera gallery photo editor android archived:false stars:>50";
        if (hasAny(k, "health", "سلامت", "ورزش", "fitness"))
            return "fitness health tracker pedometer android archived:false stars:>50";
        if (hasAny(k, "work", "کار", "office", "اداری"))
            return "office document pdf scanner notes android archived:false stars:>50";
        return semanticQuery(useCaseKey);
    }

    // =====================================================================
    // 8) Hidden gem / trending / new project scores
    // =====================================================================

    /** Quality project that is still under the radar (few stars, well kept). */
    public static int hiddenGemScore(GitHubApi.Repo r) {
        if (r == null || r.archived) return 0;
        int quality = repoIntelligenceScore(r);
        // Sweet spot: roughly 20..3000 stars. Huge projects are not "hidden".
        int obscurity;
        if (r.stars < 5) obscurity = 25;
        else if (r.stars < 50) obscurity = 70;
        else if (r.stars < 500) obscurity = 100;
        else if (r.stars < 2000) obscurity = 85;
        else if (r.stars < 5000) obscurity = 55;
        else if (r.stars < 15000) obscurity = 25;
        else obscurity = 5;
        long push = pushDays(r);
        int freshness = push < 0 ? 30 : push <= 30 ? 100 : push <= 90 ? 85
                : push <= 180 ? 65 : push <= 365 ? 40 : 15;
        return clamp((int) Math.round(quality * 0.45 + obscurity * 0.35 + freshness * 0.20));
    }

    /**
     * Momentum estimate for a window (days). Without historical star data we
     * approximate velocity as stars/age and weight recent activity; a shorter
     * window rewards very recent pushes more.
     */
    public static int trendingScore(GitHubApi.Repo r, int daysWindow) {
        if (r == null || r.archived) return 0;
        int window = daysWindow <= 0 ? 30 : Math.min(daysWindow, 365);
        long age = Math.max(1, ageDays(r) < 0 ? 365 : ageDays(r));
        double starsPerDay = (double) r.stars / (double) age;
        int velocity = (int) Math.round(Math.min(1.0, Math.log10(starsPerDay + 1.0) / 1.7) * 45);
        long push = pushDays(r);
        int recency;
        if (push < 0) recency = 5;
        else if (push <= window) recency = 35;
        else if (push <= window * 2L) recency = 25;
        else if (push <= 180) recency = 15;
        else if (push <= 365) recency = 7;
        else recency = 0;
        int community = logPts(r.forks, 3.0, 10) + logPts(r.watchers, 2.7, 10);
        return clamp(velocity + recency + community);
    }

    /** Promising brand-new project (young, already noticed, actively pushed). */
    public static int newProjectScore(GitHubApi.Repo r) {
        if (r == null || r.archived) return 0;
        long age = ageDays(r);
        if (age < 0) return 20;
        int youth = age <= 30 ? 35 : age <= 90 ? 32 : age <= 180 ? 26
                : age <= 365 ? 16 : age <= 730 ? 7 : 0;
        double starsPerDay = (double) r.stars / (double) Math.max(1, age);
        int traction = (int) Math.round(Math.min(1.0, Math.log10(starsPerDay + 1.0) / 1.5) * 35);
        long push = pushDays(r);
        int activity = push < 0 ? 5 : push <= 7 ? 20 : push <= 30 ? 16 : push <= 90 ? 10 : 3;
        int presentation = 0;
        if (s(r.description).trim().length() >= 30) presentation += 4;
        if (!splitCsv(r.topics).isEmpty()) presentation += 3;
        if (!blank(r.license)) presentation += 3;
        return clamp(youth + traction + activity + presentation);
    }

    // =====================================================================
    // 9) Similarity
    // =====================================================================

    /** 0-100 similarity: language, topics, description tokens, size closeness. */
    public static int similarityScore(GitHubApi.Repo a, GitHubApi.Repo b) {
        if (a == null || b == null) return 0;
        int score = 0;
        if (!blank(a.language) && s(a.language).equalsIgnoreCase(s(b.language))) score += 25;
        else if (blank(a.language) && blank(b.language)) score += 5;

        Set<String> ta = new HashSet<>(splitCsv(a.topics));
        Set<String> tb = new HashSet<>(splitCsv(b.topics));
        score += (int) Math.round(35.0 * jaccard(ta, tb));

        Set<String> da = tokens(s(a.description) + " " + s(a.fullName));
        Set<String> db = tokens(s(b.description) + " " + s(b.fullName));
        score += (int) Math.round(30.0 * jaccard(da, db));

        if (a.sizeKb > 0 && b.sizeKb > 0) {
            double ratio = (double) Math.min(a.sizeKb, b.sizeKb) / (double) Math.max(a.sizeKb, b.sizeKb);
            score += (int) Math.round(10.0 * ratio);
        } else {
            score += 3;
        }
        return clamp(score);
    }

    private static double jaccard(Set<String> a, Set<String> b) {
        if (a.isEmpty() && b.isEmpty()) return 0.0;
        Set<String> inter = new HashSet<>(a);
        inter.retainAll(b);
        Set<String> union = new HashSet<>(a);
        union.addAll(b);
        return union.isEmpty() ? 0.0 : (double) inter.size() / (double) union.size();
    }

    // =====================================================================
    // 10) Changelog classification
    // =====================================================================

    /** Group release-note lines into new / fixes / security / breaking / other. */
    public static String changelogClassify(String body, boolean fa) {
        Map<String, List<String>> groups = new LinkedHashMap<>();
        groups.put("security", new ArrayList<String>());
        groups.put("breaking", new ArrayList<String>());
        groups.put("new", new ArrayList<String>());
        groups.put("fixes", new ArrayList<String>());
        groups.put("other", new ArrayList<String>());

        if (!blank(body)) {
            int kept = 0;
            for (String raw : body.split("\\r?\\n")) {
                if (kept >= 80) break;
                String line = raw.trim()
                        .replaceAll("^[#>*\\-+•\\s]+", "")
                        .replaceAll("\\*\\*([^*]+)\\*\\*", "$1")
                        .trim();
                if (line.length() < 3) continue;
                if (line.length() > 200) line = line.substring(0, 200) + "…";
                String l = low(line);
                String cat;
                if (hasAny(l, "security", "cve-", "vulnerab", "exploit", "امنیتی", "آسیب‌پذیری", "آسیب پذیری"))
                    cat = "security";
                else if (hasAny(l, "breaking", "removed", "drop support", "incompatible",
                        "migration required", "حذف شد", "ناسازگار"))
                    cat = "breaking";
                else if (hasAny(l, "fix", "bug", "crash", "resolved", "patch", "رفع", "اصلاح", "باگ"))
                    cat = "fixes";
                else if (hasAny(l, "add", "new ", "feature", "introduc", "support for",
                        "افزوده", "قابلیت جدید", "جدید"))
                    cat = "new";
                else cat = "other";
                groups.get(cat).add(line);
                kept++;
            }
        }

        String[][] titles = fa
                ? new String[][]{{"security", "🔒 امنیتی"}, {"breaking", "⚠️ تغییرات مهم/ناسازگار"},
                   {"new", "✨ قابلیت‌های جدید"}, {"fixes", "🛠 رفع اشکال"}, {"other", "• سایر"}}
                : new String[][]{{"security", "🔒 Security"}, {"breaking", "⚠️ Breaking changes"},
                   {"new", "✨ New features"}, {"fixes", "🛠 Fixes"}, {"other", "• Other"}};
        StringBuilder b = new StringBuilder();
        for (String[] t : titles) {
            List<String> lines = groups.get(t[0]);
            if (lines.isEmpty()) continue;
            if (b.length() > 0) b.append("\n");
            b.append(t[1]).append(" (").append(lines.size()).append(")\n");
            for (String line : lines) b.append("  • ").append(line).append("\n");
        }
        if (b.length() == 0)
            return fa ? "توضیحات این نسخه خالی یا نامشخص است."
                      : "This release has no readable notes.";
        return b.toString().trim();
    }

    // =====================================================================
    // 11) Issue classification
    // =====================================================================

    /** Count issues by primary category: crash/battery/data/ads/install/ui/feature/other. */
    public static String issueClassify(List<GitHubApi.Issue> issues, boolean fa) {
        String[] cats = {"crash", "battery", "data", "ads", "install", "ui", "feature", "other"};
        Map<String, Integer> counts = new HashMap<>();
        for (String c : cats) counts.put(c, 0);
        int total = 0, open = 0;
        if (issues != null) {
            for (GitHubApi.Issue issue : issues) {
                if (issue == null || issue.isPullRequest) continue;
                total++;
                if ("open".equalsIgnoreCase(s(issue.state))) open++;
                String text = low(s(issue.title) + " " + s(issue.body) + " " + s(issue.labels));
                String cat;
                if (hasAny(text, "crash", "force close", "anr", "freeze", "not responding",
                        "کرش", "بسته میشه", "هنگ"))
                    cat = "crash";
                else if (hasAny(text, "battery", "drain", "overheat", "باتری", "داغ"))
                    cat = "battery";
                else if (hasAny(text, "data loss", "deleted", "sync", "backup", "lost my",
                        "حذف شد", "اطلاعاتم", "همگام"))
                    cat = "data";
                else if (hasAny(text, "ads", "advert", "tracker", "tracking", "تبلیغ", "ردیاب"))
                    cat = "ads";
                else if (hasAny(text, "install", "apk", "parse error", "update fail",
                        "نصب", "آپدیت نمیشه", "به روزرسانی"))
                    cat = "install";
                else if (hasAny(text, "ui", "layout", "dark mode", "theme", "rtl", "font",
                        "رابط کاربری", "تم تیره", "فونت"))
                    cat = "ui";
                else if (hasAny(text, "feature", "request", "please add", "enhancement",
                        "قابلیت", "اضافه کنید", "پیشنهاد"))
                    cat = "feature";
                else cat = "other";
                counts.put(cat, counts.get(cat) + 1);
            }
        }
        Map<String, String> labels = new HashMap<>();
        if (fa) {
            labels.put("crash", "کرش/هنگ"); labels.put("battery", "باتری");
            labels.put("data", "داده/همگام‌سازی"); labels.put("ads", "تبلیغات/ردیابی");
            labels.put("install", "نصب/به‌روزرسانی"); labels.put("ui", "رابط کاربری");
            labels.put("feature", "درخواست قابلیت"); labels.put("other", "سایر");
        } else {
            labels.put("crash", "Crash/freeze"); labels.put("battery", "Battery");
            labels.put("data", "Data/sync"); labels.put("ads", "Ads/tracking");
            labels.put("install", "Install/update"); labels.put("ui", "UI");
            labels.put("feature", "Feature requests"); labels.put("other", "Other");
        }
        StringBuilder b = new StringBuilder();
        b.append(fa ? "خلاصه ایشوها: " : "Issue summary: ").append(total)
         .append(fa ? " ایشو (" + open + " باز)\n" : " issue(s) (" + open + " open)\n");
        if (total == 0) {
            b.append(fa ? "ایشویی برای دسته‌بندی نیست." : "No issues to classify.");
            return b.toString();
        }
        for (String c : cats) {
            int n = counts.get(c);
            if (n == 0) continue;
            b.append("• ").append(labels.get(c)).append(": ").append(n)
             .append(" (").append(Math.round(100.0 * n / total)).append("%)\n");
        }
        int crash = counts.get("crash");
        if (crash * 3 >= total && total >= 3)
            b.append(fa ? "⚠️ سهم کرش بالاست؛ قبل از نصب نسخه آخر را با احتیاط امتحان کن."
                        : "⚠️ Crash reports are a large share; try the latest version with care.");
        return b.toString().trim();
    }

    // =====================================================================
    // 12) License explanation
    // =====================================================================

    /** Plain-language license summary (not legal advice). */
    public static String licenseExplain(String spdx, boolean fa) {
        String id = low(spdx).trim().replace('_', '-').replace(' ', '-');
        String name, bodyFa, bodyEn;
        if (id.contains("agpl")) {
            name = "AGPL-3.0";
            bodyFa = "آزاد و کپی‌لفت قوی: استفاده و تغییر آزاد است، اما اگر نسخه تغییریافته را حتی به‌صورت سرویس شبکه‌ای ارائه کنی باید سورسش را هم منتشر کنی.";
            bodyEn = "Strong copyleft: free to use and modify, but if you offer a modified version even as a network service, you must publish its source.";
        } else if (id.contains("lgpl")) {
            name = "LGPL";
            bodyFa = "کپی‌لفت ملایم: می‌توانی در برنامه‌های دیگر (حتی تجاری) به‌صورت کتابخانه استفاده کنی؛ تغییرات خود کتابخانه باید متن‌باز بماند.";
            bodyEn = "Weak copyleft: you may use it as a library in other (even commercial) apps; changes to the library itself must stay open source.";
        } else if (id.contains("gpl")) {
            name = "GPL";
            bodyFa = "آزاد و کپی‌لفت: استفاده، تغییر و توزیع آزاد است، ولی هر نسخه توزیع‌شده باید با همین لایسنس و همراه سورس منتشر شود.";
            bodyEn = "Copyleft: free to use, modify and distribute, but distributed versions must ship under the same license with source code.";
        } else if (id.contains("apache")) {
            name = "Apache-2.0";
            bodyFa = "آزاد و permissive: استفاده تجاری، تغییر و توزیع آزاد است؛ باید متن لایسنس و اطلاعیه کپی‌رایت را نگه داری و تغییرات مهم را مشخص کنی. شامل اعطای حق پتنت هم هست.";
            bodyEn = "Permissive: commercial use, modification and distribution allowed; keep the license/copyright notices and mark significant changes. Includes a patent grant.";
        } else if (id.contains("mpl") || id.contains("mozilla")) {
            name = "MPL-2.0";
            bodyFa = "کپی‌لفت در سطح فایل: فایل‌های تغییریافته باید متن‌باز بمانند، اما می‌توانی آن‌ها را کنار کد اختصاصی خودت در یک برنامه بزرگ‌تر استفاده کنی.";
            bodyEn = "File-level copyleft: modified files must stay open, but they may be combined with your own proprietary code in a larger work.";
        } else if (id.equals("mit") || id.startsWith("mit-")) {
            name = "MIT";
            bodyFa = "خیلی آزاد و ساده: تقریباً هر کاری (از جمله استفاده تجاری و بستن سورس نسخه خودت) مجاز است؛ فقط اطلاعیه کپی‌رایت و متن لایسنس را نگه دار.";
            bodyEn = "Very permissive and simple: almost anything is allowed, including commercial use and closed-source derivatives; just keep the copyright and license notice.";
        } else if (id.contains("bsd")) {
            name = "BSD";
            bodyFa = "آزاد و permissive شبیه MIT: استفاده و توزیع (حتی تجاری) آزاد است با نگه داشتن اطلاعیه کپی‌رایت؛ نام پروژه/سازندگان را برای تبلیغ نسخه خودت استفاده نکن.";
            bodyEn = "Permissive, similar to MIT: use and redistribution (even commercial) allowed with the copyright notice kept; do not use the project/authors' names to endorse your version.";
        } else if (id.contains("unlicense") || id.contains("cc0") || id.contains("wtfpl")) {
            name = "Unlicense / CC0";
            bodyFa = "عملاً مالکیت عمومی: بدون تقریباً هیچ محدودیتی می‌توانی استفاده، تغییر و توزیع کنی.";
            bodyEn = "Effectively public domain: use, modify and distribute with almost no restrictions.";
        } else if (id.isEmpty() || id.contains("none") || id.contains("noassertion")) {
            name = fa ? "نامشخص" : "Unknown";
            bodyFa = "لایسنس مشخصی ثبت نشده؛ از نظر قانونی یعنی همه حقوق محفوظ است و اجازه استفاده/توزیع روشن نیست. برای استفاده شخصی معمولاً مشکلی نیست، ولی برای انتشار مجدد از سازنده اجازه بگیر.";
            bodyEn = "No license is declared; legally that means all rights reserved and reuse rights are unclear. Personal use is usually fine, but ask the author before redistributing.";
        } else {
            name = s(spdx).trim();
            bodyFa = "این لایسنس در فهرست شناخته‌شده ما نیست؛ متن کاملش را در مخزن بخوان قبل از استفاده یا توزیع مجدد.";
            bodyEn = "This license is not in our known list; read its full text in the repository before reusing or redistributing.";
        }
        return (fa ? "لایسنس: " : "License: ") + name + "\n" + (fa ? bodyFa : bodyEn)
                + "\n" + (fa ? "(توضیح ساده است، مشاوره حقوقی نیست.)"
                             : "(Plain-language summary, not legal advice.)");
    }

    // =====================================================================
    // 13) Documentation quality
    // =====================================================================

    /** 0-100 README/docs quality from content signals + repo metadata. */
    public static int docsQualityScore(String readme, GitHubApi.Repo repo) {
        String md = s(readme);
        String l = low(md);
        int score = 0;
        int len = md.trim().length();
        if (len >= 8000) score += 20;
        else if (len >= 4000) score += 17;
        else if (len >= 2000) score += 13;
        else if (len >= 800) score += 9;
        else if (len >= 200) score += 5;
        else if (len > 0) score += 2;

        int headings = countOccurrences(md, "\n#") + (md.startsWith("#") ? 1 : 0);
        if (headings >= 8) score += 12;
        else if (headings >= 5) score += 10;
        else if (headings >= 3) score += 7;
        else if (headings >= 1) score += 4;

        if (hasAny(l, "install", "installation", "download", "نصب", "دانلود")) score += 14;
        if (hasAny(l, "usage", "getting started", "how to use", "نحوه استفاده", "شروع")) score += 10;
        if (hasAny(l, "screenshot", "screenshots", "اسکرین‌شات", "اسکرین شات")
                || md.contains("![")) score += 12;
        if (hasAny(l, "faq", "frequently asked", "سوالات متداول", "پرسش")) score += 8;
        if (hasAny(l, "contributing", "contribute", "مشارکت")) score += 8;
        if (hasAny(l, "license", "لایسنس") || (repo != null && !blank(repo.license))) score += 8;
        if (md.contains("```")) score += 4;
        if (md.contains("](")) score += 4;
        return clamp(score);
    }

    public static String docsQualityReasons(String readme, GitHubApi.Repo repo, boolean fa) {
        String md = s(readme);
        String l = low(md);
        StringBuilder b = new StringBuilder();
        b.append(fa ? "امتیاز کیفیت مستندات: " : "Documentation quality: ")
         .append(docsQualityScore(readme, repo)).append("/100\n");
        check(b, md.trim().length() >= 2000, fa, "توضیحات کافی", "enough detail",
                "توضیحات کوتاه", "short readme");
        check(b, hasAny(l, "install", "installation", "download", "نصب", "دانلود"), fa,
                "راهنمای نصب دارد", "install guide", "راهنمای نصب ندارد", "no install guide");
        check(b, hasAny(l, "usage", "getting started", "how to use", "نحوه استفاده"), fa,
                "راهنمای استفاده دارد", "usage guide", "راهنمای استفاده ندارد", "no usage guide");
        check(b, md.contains("![") || hasAny(l, "screenshot", "اسکرین"), fa,
                "اسکرین‌شات دارد", "screenshots", "اسکرین‌شات ندارد", "no screenshots");
        check(b, hasAny(l, "faq", "frequently asked", "سوالات متداول"), fa,
                "بخش سوالات متداول دارد", "FAQ section", "سوالات متداول ندارد", "no FAQ");
        check(b, hasAny(l, "contributing", "contribute", "مشارکت"), fa,
                "راهنمای مشارکت دارد", "contributing guide", "راهنمای مشارکت ندارد", "no contributing guide");
        check(b, hasAny(l, "license", "لایسنس") || (repo != null && !blank(repo.license)), fa,
                "لایسنس مشخص است", "license stated", "لایسنس نامشخص", "license unclear");
        return b.toString().trim();
    }

    private static void check(StringBuilder b, boolean ok, boolean fa,
                              String yesFa, String yesEn, String noFa, String noEn) {
        b.append(ok ? "✓ " : "✗ ").append(fa ? (ok ? yesFa : noFa) : (ok ? yesEn : noEn)).append("\n");
    }

    private static int countOccurrences(String hay, String needle) {
        int n = 0, i = 0;
        while ((i = hay.indexOf(needle, i)) >= 0) { n++; i += needle.length(); }
        return n;
    }

    // =====================================================================
    // 14) Decision ranking + report
    // =====================================================================

    /**
     * Rank candidates for a stated need: 70% intelligence + 30% semantic
     * match (when needsText is empty, pure intelligence). Returns a new list;
     * the input is not modified.
     */
    public static List<GitHubApi.Repo> decisionRank(List<GitHubApi.Repo> repos, final String needsText) {
        List<GitHubApi.Repo> out = new ArrayList<>();
        if (repos != null) for (GitHubApi.Repo r : repos) if (r != null) out.add(r);
        final Map<GitHubApi.Repo, Integer> score = new HashMap<>();
        for (GitHubApi.Repo r : out) {
            int intel = repoIntelligenceScore(r);
            int match = blank(needsText) ? intel : semanticMatchScore(r, needsText);
            score.put(r, (int) Math.round(intel * 0.70 + match * 0.30));
        }
        Collections.sort(out, new Comparator<GitHubApi.Repo>() {
            @Override public int compare(GitHubApi.Repo a, GitHubApi.Repo b) {
                int d = score.get(b) - score.get(a);
                if (d != 0) return d;
                return Long.compare(b.stars, a.stars);
            }
        });
        return out;
    }

    /** Pros/cons report for the top candidates (max 5 shown). */
    public static String decisionReport(List<GitHubApi.Repo> top, boolean fa) {
        if (top == null || top.isEmpty())
            return fa ? "گزینه‌ای برای مقایسه نیست." : "No candidates to compare.";
        StringBuilder b = new StringBuilder();
        b.append(fa ? "گزارش تصمیم‌گیری (بر اساس اطلاعات عمومی گیت‌هاب):\n"
                    : "Decision report (from public GitHub metadata):\n");
        int shown = 0;
        for (GitHubApi.Repo r : top) {
            if (r == null || shown >= 5) continue;
            shown++;
            b.append("\n").append(shown).append(") ").append(s(r.fullName))
             .append(" — ").append(fa ? "امتیاز " : "score ")
             .append(repoIntelligenceScore(r)).append("/100, ⭐").append(fmt(r.stars)).append("\n");
            List<String> pros = new ArrayList<>(), cons = new ArrayList<>();
            long push = pushDays(r);
            if (push >= 0 && push <= 90) pros.add(fa ? "به‌تازگی فعال بوده" : "recently active");
            if (push > 365) cons.add(fa ? "بیش از یک سال بی‌فعالیت" : "inactive for over a year");
            if (r.archived) cons.add(fa ? "آرشیو شده" : "archived");
            if (r.stars >= 1000) pros.add(fa ? "جامعه بزرگ" : "large community");
            if (r.stars < 50) cons.add(fa ? "جامعه کوچک/کم‌شناخته" : "small, little-known community");
            if (!blank(r.license)) pros.add((fa ? "لایسنس روشن: " : "clear license: ") + r.license);
            else cons.add(fa ? "لایسنس نامشخص" : "license unclear");
            if (!blank(r.homepage)) pros.add(fa ? "وب‌سایت رسمی دارد" : "has a homepage");
            if (s(r.description).trim().length() >= 30) pros.add(fa ? "توضیحات کامل" : "detailed description");
            else cons.add(fa ? "توضیحات ناقص" : "thin description");
            if (r.openIssues >= 100) cons.add(fa ? "ایشوهای باز زیاد (" + r.openIssues + ")"
                                                 : "many open issues (" + r.openIssues + ")");
            int risk = abandonmentRisk(r);
            if (risk >= 55) cons.add(fa ? "ریسک رها شدن بالا" : "high abandonment risk");
            else if (risk <= 20) pros.add(fa ? "ریسک رها شدن پایین" : "low abandonment risk");
            if (!pros.isEmpty()) b.append(fa ? "   مزایا: " : "   Pros: ")
                    .append(join(pros, fa ? "، " : ", ")).append("\n");
            if (!cons.isEmpty()) b.append(fa ? "   معایب: " : "   Cons: ")
                    .append(join(cons, fa ? "، " : ", ")).append("\n");
        }
        b.append("\n").append(fa ? "پیشنهاد نهایی را با نیاز خودت بسنج؛ این گزارش برآورد محلی است."
                                 : "Weigh the final choice against your own needs; this is a local estimate.");
        return b.toString();
    }

    private static String join(List<String> parts, String sep) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) {
            if (b.length() > 0) b.append(sep);
            b.append(p);
        }
        return b.toString();
    }

    // =====================================================================
    // 15) Trust components (explainable)
    // =====================================================================

    /**
     * Explainable trust breakdown: publisher / source / privacy /
     * compatibility, each 0-100 with the signals behind it. Privacy is a
     * keyword heuristic only — real privacy needs a code/manifest review.
     */
    public static String trustComponents(GitHubApi.Repo r, boolean fa) {
        if (r == null) return fa ? "اطلاعاتی در دست نیست." : "No data available.";
        String text = repoText(r);

        int publisher = 20;
        if (!blank(r.ownerLogin)) publisher += 20;
        if (!blank(r.homepage)) publisher += 20;
        publisher += logPts(r.watchers, 3.0, 20);
        if (r.stars >= 1000) publisher += 20;
        else if (r.stars >= 100) publisher += 12;
        else if (r.stars >= 10) publisher += 6;
        publisher = clamp(publisher);

        int source = 10;
        if (!blank(r.license)) source += 25;
        if (s(r.description).trim().length() >= 30) source += 15;
        if (splitCsv(r.topics).size() >= 3) source += 15;
        long push = pushDays(r);
        if (push >= 0 && push <= 180) source += 25;
        else if (push >= 0 && push <= 365) source += 12;
        if (!blank(r.defaultBranch)) source += 10;
        if (r.archived) source = Math.min(source, 30);
        source = clamp(source);

        int privacy = 60; // unknown baseline; keywords move it either way
        if (hasAny(text, "privacy", "tracker-free", "no tracker", "no tracking",
                "ad-free", "foss", "offline")) privacy += 25;
        if (hasAny(text, "analytics", "advertising", "ads", "tracking", "telemetry",
                "firebase", "google services")) privacy -= 25;
        if (!blank(r.license)) privacy += 10;
        privacy = clamp(privacy);

        int compat = 30;
        String lang = low(r.language);
        if (hasAny(lang, "kotlin", "java")) compat += 30;
        else if (!lang.isEmpty()) compat += 15;
        if (push >= 0 && push <= 365) compat += 20;
        else if (push > 730) compat -= 10;
        if (r.sizeKb > 0 && r.sizeKb <= 51200) compat += 20;       // <= ~50MB repo
        else if (r.sizeKb > 512000) compat -= 10;                  // > ~500MB repo
        compat = clamp(compat);

        int overall = clamp((publisher + source + privacy + compat) / 4);
        StringBuilder b = new StringBuilder();
        b.append(fa ? "اعتماد کلی (برآورد): " : "Overall trust (estimate): ")
         .append(overall).append("/100\n");
        b.append(fa ? "• ناشر: " : "• Publisher: ").append(publisher).append("/100 — ")
         .append(blank(r.ownerLogin) ? (fa ? "سازنده نامشخص" : "owner unknown") : r.ownerLogin)
         .append(fa ? "، ⭐" : ", ⭐").append(fmt(r.stars))
         .append(blank(r.homepage) ? (fa ? "، بدون وب‌سایت" : ", no homepage")
                                   : (fa ? "، وب‌سایت دارد" : ", has homepage")).append("\n");
        b.append(fa ? "• سورس و نگهداری: " : "• Source & maintenance: ").append(source).append("/100 — ")
         .append(fa ? "لایسنس: " : "license: ")
         .append(blank(r.license) ? (fa ? "نامشخص" : "unknown") : r.license)
         .append(push >= 0 ? (fa ? "، آخرین فعالیت " + push + " روز پیش"
                                : ", last activity " + push + "d ago")
                           : (fa ? "، فعالیت نامشخص" : ", activity unknown"))
         .append(r.archived ? (fa ? "، آرشیو شده" : ", archived") : "").append("\n");
        b.append(fa ? "• حریم خصوصی: " : "• Privacy: ").append(privacy).append("/100 — ")
         .append(fa ? "فقط بر اساس کلمات کلیدی توضیحات/تاپیک‌هاست؛ برای اطمینان، مجوزهای برنامه و سورس را بررسی کن."
                    : "keyword heuristic from description/topics only; check app permissions and source to be sure.")
         .append("\n");
        b.append(fa ? "• سازگاری: " : "• Compatibility: ").append(compat).append("/100 — ")
         .append(fa ? "زبان: " : "language: ")
         .append(blank(r.language) ? (fa ? "نامشخص" : "unknown") : r.language)
         .append(r.sizeKb > 0 ? (fa ? "، حجم مخزن حدود " + Math.max(1, r.sizeKb / 1024) + " مگابایت"
                                   : ", repo size ~" + Math.max(1, r.sizeKb / 1024) + " MB") : "")
         .append("\n");
        b.append(fa ? "این بخش‌بندی برای شفافیت است و جای بررسی دستی را نمی‌گیرد."
                    : "This breakdown is for transparency and does not replace manual review.");
        return b.toString();
    }

    // =====================================================================
    // 16) Local code explainer (heuristic)
    // =====================================================================

    /** Heuristic, offline explanation of a code snippet's structure. */
    public static String codeExplainerLocal(String codeSnippet, boolean fa) {
        String code = s(codeSnippet);
        if (code.trim().isEmpty())
            return fa ? "کدی برای توضیح داده نشده." : "No code was provided.";
        if (code.length() > 20000) code = code.substring(0, 20000);
        String l = low(code);
        int lines = code.split("\\r?\\n").length;

        List<String> classes = findAll(code, "(?:class|interface|object|enum)\\s+([A-Za-z_]\\w*)", 8);
        List<String> methods = findAll(code,
                "(?:public|private|protected|fun|void|static|override)[^=;()]*?\\b([A-Za-z_]\\w*)\\s*\\(", 10);
        int imports = countOccurrences(l, "import ");
        int loops = countOccurrences(l, "for (") + countOccurrences(l, "for(")
                + countOccurrences(l, "while (") + countOccurrences(l, "while(")
                + countOccurrences(l, ".foreach");
        int conditions = countOccurrences(l, "if (") + countOccurrences(l, "if(")
                + countOccurrences(l, "when (") + countOccurrences(l, "switch");

        StringBuilder b = new StringBuilder();
        b.append(fa ? "توضیح محلی کد (تحلیل اکتشافی/هیوریستیک، نه هوش مصنوعی):\n"
                    : "Local code explanation (heuristic analysis, not AI):\n");
        b.append(fa ? "• حجم: حدود " + lines + " خط، " + imports + " ایمپورت.\n"
                    : "• Size: about " + lines + " lines, " + imports + " imports.\n");
        if (!classes.isEmpty())
            b.append(fa ? "• کلاس/اینترفیس‌ها: " : "• Classes/interfaces: ")
             .append(join(classes, ", ")).append("\n");
        if (!methods.isEmpty())
            b.append(fa ? "• متدهای دیده‌شده: " : "• Methods seen: ")
             .append(join(methods, ", ")).append("\n");
        if (loops > 0 || conditions > 0)
            b.append(fa ? "• منطق کنترلی: " + loops + " حلقه و " + conditions + " شرط — یعنی روی داده‌ها پیمایش و تصمیم‌گیری می‌کند.\n"
                        : "• Control flow: " + loops + " loop(s) and " + conditions + " condition(s) — it iterates over data and branches on it.\n");
        if (hasAny(l, "http", "urlconnection", "okhttp", "retrofit", "socket", "fetch("))
            b.append(fa ? "• شبکه: درخواست اینترنتی دارد (دانلود/ارسال داده).\n"
                        : "• Networking: makes internet requests (downloads/uploads data).\n");
        if (hasAny(l, "file", "inputstream", "outputstream", "sharedpreferences", "datastore"))
            b.append(fa ? "• فایل/ذخیره‌سازی: روی حافظه گوشی می‌خواند یا می‌نویسد.\n"
                        : "• Files/storage: reads or writes device storage.\n");
        if (hasAny(l, "sqlite", "room", "database", "dao"))
            b.append(fa ? "• دیتابیس: داده‌ها را در پایگاه داده محلی نگه می‌دارد.\n"
                        : "• Database: stores data in a local database.\n");
        if (hasAny(l, "activity", "fragment", "composable", "setcontentview", "viewmodel", "recyclerview"))
            b.append(fa ? "• رابط کاربری اندروید: صفحه/نمایش می‌سازد و با کاربر تعامل دارد.\n"
                        : "• Android UI: builds screens and interacts with the user.\n");
        if (hasAny(l, "thread", "coroutine", "executor", "async", "suspend", "handler"))
            b.append(fa ? "• هم‌زمانی: کارها را در پس‌زمینه/نخ جدا اجرا می‌کند تا برنامه هنگ نکند.\n"
                        : "• Concurrency: runs work in the background so the app stays responsive.\n");
        if (hasAny(l, "cipher", "messagedigest", "encrypt", "decrypt", "keystore"))
            b.append(fa ? "• رمزنگاری: داده‌ها را رمزگذاری/رمزگشایی می‌کند.\n"
                        : "• Crypto: encrypts/decrypts data.\n");
        if (hasAny(l, "catch", "try {", "try{", "throws", "exception"))
            b.append(fa ? "• مدیریت خطا: برای خطاهای احتمالی try/catch دارد.\n"
                        : "• Error handling: has try/catch around failure-prone code.\n");
        b.append(fa ? "برای فهم دقیق رفتار، نام متدها و کامنت‌های خود کد را هم بخوان."
                    : "For exact behaviour, also read the method names and comments in the code.");
        return b.toString();
    }

    private static List<String> findAll(String text, String regex, int max) {
        List<String> out = new ArrayList<>();
        try {
            Matcher m = Pattern.compile(regex).matcher(text);
            while (m.find() && out.size() < max) {
                String g = m.group(1);
                if (g != null && !out.contains(g)
                        && !Arrays.asList("if", "for", "while", "return", "new", "catch").contains(g))
                    out.add(g);
            }
        } catch (Exception ignored) { /* heuristic only */ }
        return out;
    }

    // =====================================================================
    // 17) Local debug assistant (heuristic)
    // =====================================================================

    /** Classify a crash/log text and suggest concrete next steps. */
    public static String debugAssistantLocal(String logText, boolean fa) {
        String log = s(logText);
        if (log.trim().isEmpty())
            return fa ? "لاگی برای بررسی داده نشده." : "No log text was provided.";
        if (log.length() > 30000) log = log.substring(0, 30000);
        String l = low(log);

        String typeFa, typeEn, stepsFa, stepsEn;
        if (hasAny(l, "nullpointerexception", "kotlinnullpointer", "null pointer")) {
            typeFa = "NullPointerException — استفاده از شیء خالی (null)";
            typeEn = "NullPointerException — using a null object";
            stepsFa = "۱) اولین خط «Caused by» و شماره خط برنامه خودت را پیدا کن. ۲) ببین کدام متغیر قبل از استفاده مقدار نگرفته. ۳) قبلش بررسی null بگذار یا مقدار پیش‌فرض بده. ۴) اگر از Intent/باندل می‌آید، نبودن داده را هم مدیریت کن.";
            stepsEn = "1) Find the first 'Caused by' line and your own line number. 2) See which variable was never assigned. 3) Add a null check or a default value. 4) If it comes from an Intent/bundle, handle the missing-data case too.";
        } else if (hasAny(l, "outofmemoryerror", "oom", "failed to allocate")) {
            typeFa = "OutOfMemoryError — تمام شدن حافظه";
            typeEn = "OutOfMemoryError — out of memory";
            stepsFa = "۱) عکس‌های بزرگ را قبل از نمایش کوچک (downsample) کن. ۲) لیست‌های بزرگ را صفحه‌بندی کن. ۳) نشت حافظه (نگه داشتن Activity در static) را بررسی کن. ۴) روی گوشی ضعیف‌تر هم تست کن.";
            stepsEn = "1) Downsample large images before showing them. 2) Paginate large lists. 3) Check for leaks (holding an Activity in a static field). 4) Test on a weaker phone too.";
        } else if (hasAny(l, "anr", "application not responding", "input dispatching timed out")) {
            typeFa = "ANR — پاسخ ندادن برنامه (کار سنگین روی نخ اصلی)";
            typeEn = "ANR — app not responding (heavy work on the main thread)";
            stepsFa = "۱) کار شبکه/فایل/محاسبه سنگین را به نخ پس‌زمینه ببر. ۲) در onCreate/onResume کار طولانی نکن. ۳) حلقه‌های بی‌نهایت و قفل‌ها را بررسی کن.";
            stepsEn = "1) Move network/file/heavy work off the main thread. 2) Keep onCreate/onResume light. 3) Check for infinite loops and deadlocks.";
        } else if (hasAny(l, "securityexception", "permission denial", "permission denied",
                "requires android.permission")) {
            typeFa = "SecurityException — مجوز (Permission) داده نشده";
            typeEn = "SecurityException — missing permission";
            stepsFa = "۱) مجوز را در AndroidManifest اعلام کن. ۲) برای مجوزهای خطرناک، قبل از استفاده درخواست runtime بده. ۳) حالت رد شدن کاربر را هم مدیریت کن تا کرش نکند.";
            stepsEn = "1) Declare the permission in AndroidManifest. 2) For dangerous permissions, request at runtime before use. 3) Handle the user denying it without crashing.";
        } else if (hasAny(l, "unknownhostexception", "sockettimeout", "connectexception",
                "networkonmainthread", "sslhandshake", "unable to resolve host")) {
            typeFa = "خطای شبکه/اتصال";
            typeEn = "Network/connection error";
            stepsFa = "۱) اینترنت و DNS را بررسی کن. ۲) برای درخواست‌ها timeout و تلاش مجدد بگذار. ۳) خطای شبکه را به کاربر نشان بده، نه کرش. ۴) اگر NetworkOnMainThread است، درخواست را به پس‌زمینه ببر.";
            stepsEn = "1) Check connectivity and DNS. 2) Add timeouts and retries. 3) Show a network error to the user instead of crashing. 4) If it is NetworkOnMainThread, move the request to the background.";
        } else if (hasAny(l, "classnotfoundexception", "noclassdeffounderror",
                "nosuchmethoderror", "verifyerror")) {
            typeFa = "کلاس/متد پیدا نشد — ناسازگاری نسخه یا کمبود کتابخانه";
            typeEn = "Class/method not found — version mismatch or missing library";
            stepsFa = "۱) نسخه کتابخانه‌ها و minSdk را بررسی کن. ۲) اگر R8/ProGuard فعال است، قوانین keep را چک کن. ۳) بیلد تمیز (clean) بگیر و دوباره نصب کن.";
            stepsEn = "1) Check library versions and minSdk. 2) If R8/ProGuard is on, review keep rules. 3) Do a clean build and reinstall.";
        } else if (hasAny(l, "sqliteexception", "database is locked", "no such table",
                "constraint failed")) {
            typeFa = "خطای دیتابیس SQLite";
            typeEn = "SQLite database error";
            stepsFa = "۱) مهاجرت (migration) نسخه‌های دیتابیس را بررسی کن. ۲) کوئری و نام جدول/ستون‌ها را چک کن. ۳) تراکنش‌های باز مانده را ببند.";
            stepsEn = "1) Review database migrations. 2) Check the query and table/column names. 3) Close leftover transactions.";
        } else if (hasAny(l, "activitynotfoundexception", "no activity found")) {
            typeFa = "Activity پیدا نشد";
            typeEn = "Activity not found";
            stepsFa = "۱) Activity را در AndroidManifest ثبت کن. ۲) قبل از startActivity با resolveActivity بررسی کن برنامه مقصد وجود دارد. ۳) برای Intent ضمنی، حالت نبودن برنامه را مدیریت کن.";
            stepsEn = "1) Register the Activity in AndroidManifest. 2) Check resolveActivity before startActivity. 3) Handle the no-handler case for implicit intents.";
        } else if (hasAny(l, "indexoutofboundsexception", "arrayindexoutofbounds")) {
            typeFa = "IndexOutOfBounds — دسترسی خارج از محدوده لیست/آرایه";
            typeEn = "IndexOutOfBounds — list/array index out of range";
            stepsFa = "۱) قبل از دسترسی، اندازه لیست را بررسی کن. ۲) در آداپترها notify درست بده تا position قدیمی نماند. ۳) حالت خالی بودن لیست را مدیریت کن.";
            stepsEn = "1) Check the list size before accessing. 2) Notify adapters correctly so positions do not go stale. 3) Handle the empty-list case.";
        } else if (hasAny(l, "fatal exception", "exception", "error", "crash")) {
            typeFa = "کرش عمومی (نوع دقیق از لاگ مشخص نشد)";
            typeEn = "General crash (exact type not clear from the log)";
            stepsFa = "۱) خط «FATAL EXCEPTION» و اولین «Caused by» را پیدا کن. ۲) اولین خطی که نام پکیج برنامه خودت را دارد، محل شروع بررسی است. ۳) همان سناریو را دوباره تکرار و لاگ کامل بگیر.";
            stepsEn = "1) Find 'FATAL EXCEPTION' and the first 'Caused by'. 2) The first line with your own package name is where to start. 3) Reproduce the scenario and capture the full log.";
        } else {
            typeFa = "نشانه کرش مشخصی در متن دیده نشد";
            typeEn = "No clear crash signature found in the text";
            stepsFa = "لاگ کامل‌تر (شامل FATAL EXCEPTION و Caused by) بفرست تا دقیق‌تر بررسی شود.";
            stepsEn = "Send a fuller log (including FATAL EXCEPTION and Caused by) for a precise check.";
        }

        String culprit = "";
        for (String line : log.split("\\r?\\n")) {
            String t = line.trim();
            if (t.startsWith("Caused by:") || t.contains("FATAL EXCEPTION")) {
                culprit = t.length() > 180 ? t.substring(0, 180) + "…" : t;
                break;
            }
        }
        StringBuilder b = new StringBuilder();
        b.append(fa ? "تشخیص محلی خطا (هیوریستیک): " : "Local error diagnosis (heuristic): ")
         .append(fa ? typeFa : typeEn).append("\n");
        if (!culprit.isEmpty())
            b.append(fa ? "خط کلیدی لاگ: " : "Key log line: ").append(culprit).append("\n");
        b.append(fa ? "گام‌های پیشنهادی:\n" : "Suggested steps:\n").append(fa ? stepsFa : stepsEn);
        return b.toString();
    }
}
