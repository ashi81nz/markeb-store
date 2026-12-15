import com.markeb.store.ReleaseNotes;

/** v67 regression: forced-update notes language-section extraction
 *  (fa/en) and clean Markdown rendering (no raw ** or ##).
 *  Run by tests/test_security_regressions.py on the JVM. */
public class ReleaseNotesTest {
    static void check(boolean cond, String name) {
        System.out.println((cond ? "PASS" : "FAIL") + " - " + name);
        if (!cond) System.exit(1);
    }
    public static void main(String[] args) {
        String notes = "## Markeb Store v1.0 (versionCode 67)\n"
                + "\n### English\n"
                + "- **Online hash check** with no API key\n"
                + "- Detailed security report\n"
                + "\n---\n"
                + "<div dir=\"rtl\">\n"
                + "\n### فارسی\n"
                + "- **بررسی آنلاین هش** بدون هیچ کلیدی\n"
                + "- گزارش امنیتی کامل و دقیق\n"
                + "</div>\n";
        String en = ReleaseNotes.extractSection(notes, "en");
        check(en != null && en.contains("Online hash check")
                && !en.contains("بررسی آنلاین"), "extract English section");
        String fa = ReleaseNotes.extractSection(notes, "fa");
        check(fa != null && fa.contains("بررسی آنلاین هش")
                && !fa.contains("Online hash check"),
                "extract Persian section");
        check(ReleaseNotes.extractSection(notes, "de") == null,
                "other language has no section (honest fallback)");
        String enOnly = "## What's new\n- Faster downloads and bug fixes\n";
        check(ReleaseNotes.extractSection(enOnly, "en") != null,
                "single-language English notes");
        check(ReleaseNotes.extractSection(enOnly, "fa") == null,
                "no Persian section in English-only notes");

        String rendered = ReleaseNotes.renderMarkdown(
                "## What's new\n"
                + "- **Bold fix** and `code` and [link](https://example.com)\n"
                + "1. Numbered item\n"
                + "| Name | Value |\n|---|---|\n| Size | 3 MB |\n"
                + "---\n<div dir=\"rtl\">متن فارسی</div>\n");
        check(!rendered.contains("**") && !rendered.contains("##")
                && !rendered.contains("](") && !rendered.contains("<div"),
                "markdown rendered without raw syntax");
        check(rendered.contains("What's new")
                && rendered.contains("• Bold fix and code and link")
                && rendered.contains("• Numbered item")
                && rendered.contains("Size — 3 MB")
                && rendered.contains("متن فارسی"),
                "markdown headings bullets links tables kept");
        check(ReleaseNotes.isRtl("fa") && ReleaseNotes.isRtl("ar")
                && !ReleaseNotes.isRtl("en"), "RTL languages");
        check("فارسی".equals(ReleaseNotes.languageName("fa"))
                && "English".equals(ReleaseNotes.languageName("en")),
                "language names");
        System.out.println("ALL RELEASE NOTES TESTS PASS");
    }
}
