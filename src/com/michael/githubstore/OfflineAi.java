package com.michael.githubstore;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Offline intelligence engine (v34). Pure on-device reasoning: no
 * network, no model download, no data leaves the phone. It is NOT a
 * large language model and never claims to be one; it is a strong
 * local engine covering maths, unit conversion, extractive
 * summarisation, dictionary translation, password tools, text
 * analysis, app recommendations and a built-in knowledge base.
 */
final class OfflineAi {
    private OfflineAi() {}

    static String answer(String query, boolean fa) {
        if (query == null) return null;
        String q = query.trim();
        if (q.isEmpty() || q.length() > 20000) return null;
        String low = q.toLowerCase(Locale.US);

        String r;
        if ((r = math(q, low, fa)) != null) return r;
        if ((r = convert(low, fa)) != null) return r;
        if ((r = summarise(q, low, fa)) != null) return r;
        if ((r = translate(q, low, fa)) != null) return r;
        if ((r = password(q, low, fa)) != null) return r;
        if ((r = textTools(q, low, fa)) != null) return r;
        if ((r = recommend(low, fa)) != null) return r;
        if ((r = knowledge(low, fa)) != null) return r;
        if ((r = plan(q, low, fa)) != null) return r;
        return null;
    }

    private static String t(boolean fa, String f, String e) {
        return fa ? f : e;
    }

    // ---------- maths: safe recursive-descent evaluator ----------
    private static String math(String q, String low, boolean fa) {
        String expr = q.replaceAll("[۰-۹]", "");
        // Convert Persian digits.
        StringBuilder sb = new StringBuilder();
        for (char c : q.toCharArray()) {
            if (c >= '۰' && c <= '۹') sb.append((char) ('0' + c - '۰'));
            else if (c == '×') sb.append('*');
            else if (c == '÷') sb.append('/');
            else if (c == '−') sb.append('-');
            else sb.append(c);
        }
        expr = sb.toString()
                .replaceAll("(?i)محاسبه کن|حساب کن|چقدر میشه|چند میشه|calculate|what is|equals|=", " ")
                .trim();
        if (!expr.matches("[0-9+\\-*/().% ^]+") || !expr.matches(".*[0-9].*")
                || !expr.matches(".*[+\\-*/%^].*")) return null;
        try {
            Parser p = new Parser(expr);
            double v = p.parse();
            if (p.pos != expr.length() || Double.isNaN(v)
                    || Double.isInfinite(v)) return null;
            String out = (v == Math.floor(v) && Math.abs(v) < 1e15)
                    ? String.valueOf((long) v)
                    : String.format(Locale.US, "%.6f", v)
                            .replaceAll("0+$", "").replaceAll("\\.$", "");
            return t(fa, "نتیجه: ", "Result: ") + expr.trim() + " = " + out
                    + t(fa, "\n(محاسبه‌ی آفلاین روی گوشی)",
                            "\n(calculated offline on your phone)");
        } catch (Throwable e) {
            return null;
        }
    }

    private static final class Parser {
        final String s; int pos;
        Parser(String s) { this.s = s.replace(" ", ""); }
        double parse() { double v = expr(); return v; }
        double expr() {
            double v = term();
            while (pos < s.length() && (s.charAt(pos) == '+'
                    || s.charAt(pos) == '-')) {
                char op = s.charAt(pos++); double r = term();
                v = op == '+' ? v + r : v - r;
            }
            return v;
        }
        double term() {
            double v = factor();
            while (pos < s.length() && (s.charAt(pos) == '*'
                    || s.charAt(pos) == '/' || s.charAt(pos) == '%')) {
                char op = s.charAt(pos++); double r = factor();
                if ((op == '/' || op == '%') && r == 0)
                    throw new ArithmeticException("div0");
                v = op == '*' ? v * r : op == '/' ? v / r : v % r;
            }
            return v;
        }
        double factor() {
            double v = unary();
            if (pos < s.length() && s.charAt(pos) == '^') {
                pos++; v = Math.pow(v, factor());
            }
            return v;
        }
        double unary() {
            if (pos < s.length() && s.charAt(pos) == '-') { pos++; return -unary(); }
            if (pos < s.length() && s.charAt(pos) == '+') { pos++; return unary(); }
            return atom();
        }
        double atom() {
            if (pos < s.length() && s.charAt(pos) == '(') {
                pos++; double v = expr();
                if (pos >= s.length() || s.charAt(pos) != ')')
                    throw new IllegalArgumentException("paren");
                pos++; return v;
            }
            int start = pos;
            while (pos < s.length() && (Character.isDigit(s.charAt(pos))
                    || s.charAt(pos) == '.')) pos++;
            if (start == pos) throw new IllegalArgumentException("num");
            return Double.parseDouble(s.substring(start, pos));
        }
    }

    // ---------- unit conversion ----------
    private static String convert(String low, boolean fa) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "([0-9]+(?:\\.[0-9]+)?)\\s*(km|m|cm|mm|mile|miles|kg|g|lb|lbs|mb|gb|kb|tb|celsius|fahrenheit|کیلومتر|متر|سانتی|میلی|کیلوگرم|کیلو|گرم|مگابایت|گیگابایت|گیگ|مگ)")
                .matcher(low);
        if (!m.find()) return null;
        if (!(low.contains("تبدیل") || low.contains("convert")
                || low.contains("چند") || low.contains("how many")
                || low.contains("به ") || low.contains(" to "))) return null;
        double v = Double.parseDouble(m.group(1));
        String u = m.group(2);
        String out = null;
        if (u.equals("km") || u.equals("کیلومتر"))
            out = v + " km = " + fmt(v * 1000) + " m = " + fmt(v * 0.621371) + " mile";
        else if (u.equals("mile") || u.equals("miles"))
            out = v + " mile = " + fmt(v * 1.60934) + " km";
        else if (u.equals("m") || u.equals("متر"))
            out = v + " m = " + fmt(v * 100) + " cm = " + fmt(v * 3.28084) + " ft";
        else if (u.equals("cm") || u.equals("سانتی"))
            out = v + " cm = " + fmt(v / 100) + " m = " + fmt(v / 2.54) + " inch";
        else if (u.equals("kg") || u.equals("کیلوگرم") || u.equals("کیلو"))
            out = v + " kg = " + fmt(v * 1000) + " g = " + fmt(v * 2.20462) + " lb";
        else if (u.equals("g") || u.equals("گرم"))
            out = v + " g = " + fmt(v / 1000) + " kg";
        else if (u.equals("lb") || u.equals("lbs"))
            out = v + " lb = " + fmt(v * 0.453592) + " kg";
        else if (u.equals("gb") || u.equals("گیگابایت") || u.equals("گیگ"))
            out = v + " GB = " + fmt(v * 1024) + " MB";
        else if (u.equals("mb") || u.equals("مگابایت") || u.equals("مگ"))
            out = v + " MB = " + fmt(v / 1024) + " GB = " + fmt(v * 1024) + " KB";
        else if (u.equals("celsius"))
            out = v + "°C = " + fmt(v * 9 / 5 + 32) + "°F";
        else if (u.equals("fahrenheit"))
            out = v + "°F = " + fmt((v - 32) * 5 / 9) + "°C";
        if (out == null) return null;
        return out + t(fa, "\n(تبدیل آفلاین)", "\n(offline conversion)");
    }

    private static String fmt(double v) {
        if (v == Math.floor(v) && Math.abs(v) < 1e15)
            return String.valueOf((long) v);
        return String.format(Locale.US, "%.4f", v)
                .replaceAll("0+$", "").replaceAll("\\.$", "");
    }

    // ---------- extractive summarisation ----------
    private static String summarise(String q, String low, boolean fa) {
        boolean asked = low.contains("خلاصه کن") || low.contains("خلاصه‌اش")
                || low.startsWith("summarize") || low.startsWith("summarise")
                || low.contains("summary of");
        if (!asked) return null;
        String body = q.replaceFirst("(?i)خلاصه کن:?|خلاصه‌اش کن:?|summarize:?|summarise:?|summary of:?", "").trim();
        if (body.length() < 120)
            return t(fa, "متن رو بعد از «خلاصه کن» بفرست تا آفلاین خلاصه‌اش کنم.",
                    "Paste the text after \"summarize\" and I will summarise it offline.");
        String[] sentences = body.split("(?<=[.!؟?。])\\s+|\\n+");
        Map<String, Integer> freq = new HashMap<>();
        for (String w : body.toLowerCase(Locale.US)
                .split("[^\\p{L}\\p{N}]+"))
            if (w.length() > 2) freq.put(w, freq.containsKey(w) ? freq.get(w) + 1 : 1);
        List<String[]> scored = new ArrayList<>();
        for (int i = 0; i < sentences.length; i++) {
            String s = sentences[i].trim();
            if (s.length() < 15) continue;
            int score = 0;
            for (String w : s.toLowerCase(Locale.US).split("[^\\p{L}\\p{N}]+"))
                if (freq.containsKey(w)) score += freq.get(w);
            scored.add(new String[]{String.valueOf(i),
                    String.valueOf(score), s});
        }
        if (scored.isEmpty()) return null;
        Collections.sort(scored, new Comparator<String[]>() {
            public int compare(String[] a, String[] b) {
                return Integer.parseInt(b[1]) - Integer.parseInt(a[1]);
            }
        });
        int keep = Math.min(3, scored.size());
        List<String[]> top = new ArrayList<>(scored.subList(0, keep));
        Collections.sort(top, new Comparator<String[]>() {
            public int compare(String[] a, String[] b) {
                return Integer.parseInt(a[0]) - Integer.parseInt(b[0]);
            }
        });
        StringBuilder out = new StringBuilder(t(fa,
                "خلاصه‌ی آفلاین (مهم‌ترین جمله‌های متن):\n",
                "Offline summary (the most important sentences):\n"));
        for (String[] s : top) out.append("• ").append(s[2]).append("\n");
        return out.toString().trim();
    }

    // ---------- dictionary translation (common words/phrases) ----------
    private static final String[][] DICT = {
        {"سلام", "hello"}, {"خداحافظ", "goodbye"}, {"ممنون", "thank you"},
        {"لطفا", "please"}, {"بله", "yes"}, {"نه", "no"}, {"دوست", "friend"},
        {"کتاب", "book"}, {"خانه", "house"}, {"مدرسه", "school"},
        {"آب", "water"}, {"غذا", "food"}, {"عشق", "love"}, {"زندگی", "life"},
        {"زمان", "time"}, {"امروز", "today"}, {"فردا", "tomorrow"},
        {"دیروز", "yesterday"}, {"خوب", "good"}, {"بد", "bad"},
        {"بزرگ", "big"}, {"کوچک", "small"}, {"سریع", "fast"},
        {"امنیت", "security"}, {"رمز", "password"}, {"برنامه", "app"},
        {"دانلود", "download"}, {"نصب", "install"}, {"بروزرسانی", "update"},
        {"حساب", "account"}, {"تنظیمات", "settings"}, {"جستجو", "search"},
        {"گوشی", "phone"}, {"اینترنت", "internet"}, {"رایگان", "free"},
        {"پول", "money"}, {"کار", "work"}, {"خانواده", "family"},
        {"شهر", "city"}, {"کشور", "country"}, {"زبان", "language"},
        {"صبح بخیر", "good morning"}, {"شب بخیر", "good night"},
        {"چطوری", "how are you"}, {"خوبم", "I am fine"},
    };

    private static String translate(String q, String low, boolean fa) {
        if (!(low.contains("ترجمه") || low.contains("translate")
                || low.contains("به انگلیسی") || low.contains("به فارسی")
                || low.contains("in english") || low.contains("in persian")))
            return null;
        String body = q.replaceAll("(?i)ترجمه کن|ترجمه|به انگلیسی|به فارسی|translate|in english|in persian|:|؟|\\?", " ").trim();
        if (body.isEmpty())
            return t(fa, "کلمه یا جمله رو بعد از «ترجمه کن» بنویس؛ آفلاین ترجمه می‌کنم.",
                    "Write the word or phrase after \"translate\"; I translate offline.");
        StringBuilder out = new StringBuilder();
        boolean any = false;
        for (String[] pair : DICT) {
            if (body.equals(pair[0]) || body.toLowerCase(Locale.US).equals(pair[1])) {
                out.append(pair[0]).append(" = ").append(pair[1]).append("\n");
                any = true;
            }
        }
        if (!any) {
            // Word-by-word for known words.
            for (String w : body.split("\\s+")) {
                for (String[] pair : DICT) {
                    if (w.equals(pair[0])) { out.append(pair[1]).append(" "); any = true; break; }
                    if (w.toLowerCase(Locale.US).equals(pair[1])) { out.append(pair[0]).append(" "); any = true; break; }
                }
            }
        }
        if (!any)
            return t(fa, "این رو تو فرهنگ آفلاینم ندارم؛ برای ترجمه‌ی کامل، هوش آنلاین یا جستجوی وب رو فعال کن.",
                    "That is not in my offline dictionary; enable online AI or web search for full translation.");
        return t(fa, "ترجمه‌ی آفلاین: ", "Offline translation: ")
                + out.toString().trim();
    }

    // ---------- password tools ----------
    private static String password(String q, String low, boolean fa) {
        if (low.contains("رمز قوی بساز") || low.contains("پسورد بساز")
                || low.contains("generate password")
                || low.contains("strong password")) {
            String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*?";
            SecureRandom rnd = new SecureRandom();
            StringBuilder pw = new StringBuilder();
            for (int i = 0; i < 16; i++)
                pw.append(chars.charAt(rnd.nextInt(chars.length())));
            return t(fa, "رمز قوی آفلاین ساخته شد (جایی فرستاده نشد):\n",
                    "Strong password generated offline (sent nowhere):\n")
                    + pw + t(fa, "\nیه جای امن نگهش دار و برای هر حساب رمز جدا بذار.",
                            "\nKeep it somewhere safe and use a different password per account.");
        }
        if (low.contains("قدرت رمز") || low.contains("password strength")) {
            String body = q.replaceAll("(?i)قدرت رمز|password strength|:|؟|\\?", " ").trim();
            if (body.isEmpty() || body.contains(" "))
                return t(fa, "رمز رو بعد از «قدرت رمز» بنویس تا آفلاین بررسی کنم؛ جایی فرستاده نمی‌شه.",
                        "Write the password after \"password strength\"; it is checked offline and sent nowhere.");
            int score = 0;
            if (body.length() >= 8) score++;
            if (body.length() >= 12) score++;
            if (body.matches(".*[A-Z].*") && body.matches(".*[a-z].*")) score++;
            if (body.matches(".*[0-9].*")) score++;
            if (body.matches(".*[^A-Za-z0-9].*")) score++;
            String label = score <= 1 ? t(fa, "ضعیف", "weak")
                    : score <= 3 ? t(fa, "متوسط", "medium")
                    : t(fa, "قوی", "strong");
            return t(fa, "قدرت رمز: ", "Password strength: ") + label
                    + " (" + score + "/5)"
                    + t(fa, "\n(بررسی آفلاین؛ رمز جایی فرستاده نشد)",
                            "\n(checked offline; the password was sent nowhere)");
        }
        return null;
    }

    // ---------- text tools ----------
    private static String textTools(String q, String low, boolean fa) {
        if (low.contains("چند کلمه") || low.contains("word count")
                || low.contains("چند حرف") || low.contains("character count")) {
            String body = q.replaceAll("(?i)چند کلمه|چند حرف|word count|character count|:|؟|\\?", " ").trim();
            if (body.isEmpty()) return null;
            int words = body.split("\\s+").length;
            return t(fa, "این متن ", "This text has ") + words
                    + t(fa, " کلمه و ", " words and ") + body.length()
                    + t(fa, " حرف داره. (آفلاین)", " characters. (offline)");
        }
        return null;
    }

    // ---------- offline app recommendations ----------
    private static String recommend(String low, boolean fa) {
        String[][] cats = {
            {"موسیقی|music|آهنگ", "Auxio, ViMusic, Metro — پخش‌کننده‌های سبک و آفلاین موسیقی"},
            {"ویدیو|video|فیلم|پخش", "mpv-android, VLC, NewPipe — پخش ویدیو و دانلود آفلاین"},
            {"مرورگر|browser", "Firefox, Cromite, Brave — مرورگر امن و سریع"},
            {"یادداشت|note", "Joplin, Markor, Notesnook — یادداشت‌برداری آفلاین"},
            {"عکس|photo|گالری|gallery", "Aves, Fossify Gallery — گالری سبک و خصوصی"},
            {"فایل|file", "Material Files, Amaze — مدیریت فایل"},
            {"پیام|message|چت|chat", "Signal, Element, SimpleX — پیام‌رسان امن"},
            {"رمز|password", "Bitwarden, KeePassDX — مدیریت رمز عبور"},
            {"باتری|battery", "Battery Guru alternatives: AccuBattery-style trackers on GitHub"},
        };
        boolean asked = low.contains("پیشنهاد") || low.contains("recommend")
                || low.contains("برنامه‌ی") || low.contains("یه برنامه")
                || low.contains("app for") || low.contains("برنامه می‌خوام")
                || low.contains("برنامه میخوام");
        if (!asked) return null;
        for (String[] c : cats) {
            for (String key : c[0].split("\\|")) {
                if (low.contains(key)) {
                    return t(fa, "پیشنهاد آفلاین من: ", "My offline recommendation: ")
                            + c[1]
                            + t(fa, "\nبرای دانلود، اسمش رو تو جستجوی برنامه بنویس تا نسخه‌ی زنده از گیت‌هاب بیاد.",
                                    "\nSearch its name in the app to get the live GitHub release.");
                }
            }
        }
        return null;
    }

    // ---------- built-in knowledge ----------
    private static String knowledge(String low, boolean fa) {
        String[][] kb = {
            {"apk چیست|apk چیه|what is apk|ای پی کی",
             "APK فایل نصبی برنامه‌های اندرویده؛ مثل فایل نصب ویندوز. قبل از نصب، امضا و مجوزهایش را بررسی کن.",
             "An APK is the install file for Android apps. Check its signature and permissions before installing."},
            {"گیت‌هاب چیست|github چیست|what is github",
             "گیت‌هاب بزرگ‌ترین سایت میزبانی کد و برنامه‌های متن‌باز دنیاست؛ توسعه‌دهنده‌ها برنامه‌هایشان را آنجا منتشر می‌کنند و این فروشگاه مستقیم از همان‌جا دانلود می‌کند.",
             "GitHub is the world's largest code-hosting site; developers publish apps there and this store downloads directly from it."},
            {"متن‌باز|متن باز|open source",
             "متن‌باز یعنی کد برنامه عمومی است و همه می‌توانند ببینند داخلش چیست؛ برای همین شفاف‌تر و معمولاً امن‌تر است.",
             "Open source means the app's code is public, so anyone can see what is inside; that makes it more transparent and usually safer."},
            {"فیشینگ|phishing",
             "فیشینگ یعنی سایت یا پیام جعلی که رمز تو را می‌دزدد. همیشه نشانی سایت را چک کن و رمز را فقط در برنامه‌ی رسمی وارد کن.",
             "Phishing is a fake site or message that steals your password. Always check the address and enter passwords only in the official app."},
            {"احراز هویت دو مرحله|two factor|2fa",
             "احراز هویت دومرحله‌ای یعنی علاوه بر رمز، یک کد دوم هم لازم است؛ حتی اگر رمز لو برود، حساب امن می‌ماند. برای گیت‌هاب حتماً فعالش کن.",
             "Two-factor authentication needs a second code besides your password, so your account stays safe even if the password leaks. Enable it on GitHub."},
            {"هوش مصنوعی آفلاین|offline ai|آفلاین چطور",
             "هوش آفلاین این برنامه روی خود گوشی کار می‌کند: محاسبه، تبدیل واحد، خلاصه‌سازی، ترجمه‌ی پایه، پیشنهاد برنامه و دانش داخلی، بدون اینترنت و بدون ارسال هیچ داده‌ای. مدل زبانی بزرگ نیست؛ برای سؤال‌های عمومی پیچیده، هوش آنلاین یا جستجوی وب بهتر است.",
             "This app's offline intelligence runs on your phone: maths, unit conversion, summarising, basic translation, app recommendations and built-in knowledge, with no internet and no data sent. It is not a large language model; for complex general questions, online AI or web search is better."},
        };
        for (String[] e : kb) {
            for (String key : e[0].split("\\|")) {
                if (low.contains(key)) return fa ? e[1] : e[2];
            }
        }
        return null;
    }

    // ---------- planning / brainstorming ----------
    private static String plan(String q, String low, boolean fa) {
        if (!(low.contains("برنامه‌ریزی") || low.contains("برنامه ریزی")
                || low.contains("plan for") || low.contains("ایده بده")
                || low.contains("brainstorm"))) return null;
        String topic = q.replaceAll("(?i)برنامه‌ریزی کن|برنامه ریزی|ایده بده|plan for|brainstorm|:|؟|\\?", " ").trim();
        if (topic.isEmpty()) topic = t(fa, "هدفت", "your goal");
        return t(fa, "برنامه‌ی آفلاین برای «", "Offline plan for \"") + topic
                + t(fa, "»:\n۱) هدف دقیق و قابل اندازه‌گیری بنویس.\n۲) به قدم‌های کوچک روزانه تقسیمش کن.\n۳) هر روز فقط قدم همان روز را انجام بده و تیک بزن.\n۴) آخر هفته پیشرفت را بررسی و قدم بعدی را تنظیم کن.\n۵) اگر گیر کردی، از دستیار آنلاین برای جزئیات بیشتر کمک بگیر.",
                        "\":\n1) Write a precise, measurable goal.\n2) Split it into small daily steps.\n3) Do only today's step each day and tick it off.\n4) Review progress weekly and adjust the next step.\n5) If stuck, ask the online assistant for more detail.");
    }
}
