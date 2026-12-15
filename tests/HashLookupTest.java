import com.markeb.store.MoreSources;

/** v67 regression: no-key CIRCL hashlookup URL building, response
 *  parsing (trust / miss / unavailable) and exact host allowlist.
 *  Run by tests/test_security_regressions.py on the JVM. */
public class HashLookupTest {
    static void check(boolean cond, String name) {
        System.out.println((cond ? "PASS" : "FAIL") + " - " + name);
        if (!cond) System.exit(1);
    }
    public static void main(String[] args) throws Exception {
        String h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        check(MoreSources.hashLookupUrl(h).equals(
                "https://hashlookup.circl.lu/lookup/sha256/" + h),
                "hashlookup URL building");
        check(MoreSources.hashLookupUrl(h.toUpperCase()).endsWith(h),
                "hashlookup URL lowercases hash");
        boolean threw = false;
        try { MoreSources.hashLookupUrl("not-a-hash"); }
        catch (Exception e) { threw = true; }
        check(threw, "hashlookup URL rejects invalid hash");
        check(MoreSources.parseHashLookup(200,
                "{\"SHA-256\": \"E3B0\", \"hashlookup:trust\": 100}")
                .equals("known:100"), "parse trust value");
        check(MoreSources.parseHashLookup(200,
                "{\"SHA-256\": \"E3B0\"}").equals("known:-1"),
                "parse known without trust");
        check(MoreSources.parseHashLookup(404, "").equals("unknown"),
                "parse miss as unknown");
        check(MoreSources.parseHashLookup(500, "err").equals("unavailable"),
                "parse error as unavailable");
        check(MoreSources.parseHashLookup(200, "garbage").equals("unavailable"),
                "parse garbage as unavailable");
        check(MoreSources.isAllowedHost("hashlookup.circl.lu"),
                "allowlist includes hashlookup.circl.lu");
        check(!MoreSources.isAllowedHost("evil-hashlookup.circl.lu"),
                "allowlist rejects lookalike host");
        check(!MoreSources.isAllowedHost("hashlookup.circl.lu.evil.com"),
                "allowlist rejects suffix host");
        check(!MoreSources.isAllowedHost(null), "allowlist rejects null");
        check(MoreSources.cymruUrl("44d88612fea8a8f36de82e1278abb02f").equals(
                "https://dns.google/resolve?name=44d88612fea8a8f36de82e1278abb02f.malware.hash.cymru.com&type=TXT"),
                "cymru URL building");
        check(MoreSources.parseCymru(
                "{\"Status\":0,\"Answer\":[{\"data\":\"1797277464 100\"}]}")
                .equals("malicious:100"), "cymru parse malware hit");
        check(MoreSources.parseCymru("{\"Status\":3}").equals("unknown"),
                "cymru parse NXDOMAIN as unknown");
        check(MoreSources.parseCymru("garbage").equals("unavailable"),
                "cymru parse garbage as unavailable");
        check(MoreSources.isAllowedHost("dns.google"),
                "allowlist includes dns.google");
        check(MoreSources.virusTotalPageUrl(h).equals(
                "https://www.virustotal.com/gui/file/" + h),
                "virustotal report page URL");
        System.out.println("ALL HASHLOOKUP TESTS PASS");
    }
}
