# Runtime network security validation (release gate)

Status: **NOT RUN on a physical Android device or emulator for
versionCode 58**. Automated source/static/regression checks and APK builds
do not prove runtime TLS, redirect, Keystore, PackageInstaller, split-install,
or account-isolation behaviour. Do not mark these checks passed based on
source inspection or build success.

## Required test matrix

Run on Android 8/9 (API 26/28), Android 12 (API 31), and Android 15 (API 35)
where available. Use a dedicated test GitHub account and disposable OAuth app;
never use a personal production token. Capture `adb logcat -c` before each case
and inspect logs for accidental credential disclosure.

1. **TLS and hostname validation**: successful HTTPS requests to the official
   GitHub API; invalid/self-signed certificate and hostname mismatch must fail.
2. **Cleartext denial**: HTTP request must fail under the app's network security
   config; confirm no fallback silently downgrades HTTPS to HTTP.
3. **Redirect credential isolation**: simulate 301/302/307/308 from an API URL
   to an unrelated host. Verify Authorization is never sent to the second host.
4. **OAuth host confinement**: device-code and token exchange requests must go
   only to `github.com` over HTTPS, port 443; reject user-info, alternate ports,
   HTTP and lookalike domains.
5. **Download redirect chain**: test official GitHub release redirect to the
   asset CDN; ensure token is sent only to `api.github.com`, never to CDN hosts.
6. **Proxy/VPN and DNS changes**: switch Wi-Fi/mobile data, VPN on/off, and DNS
   resolver while requests are active; failures must be bounded and recoverable.
7. **Network loss/resume**: disable network mid-download; partial files must not
   be treated as complete or installed. Retry must validate final SHA-256.
8. **Sensitive-data logging**: exercise login, token rejection, API 403, download
   and install flows; logs and crash messages must not contain access/device
   tokens, authorization headers, or secret values.
9. **Rate-limit and malformed response**: test 403/429, oversized response,
   malformed JSON, slow response and connection timeout; UI must remain
   responsive and errors must not disclose secrets.
10. **Account isolation**: sign out and switch test accounts; cached private or
    account-specific data must not cross account boundaries.

## Evidence to retain

For each case record device/API level, app build hash, test date, pass/fail,
relevant redacted log excerpt, and whether the expected failure was observed.
Redact all tokens and device codes. Any unexpected cleartext, TLS bypass,
credential forwarding, secret in logs, or incomplete APK accepted for install
is a release blocker.

11. **Oversized/malformed API responses**: return >2 MiB JSON, >1 MiB README,
    >64 KiB OAuth, >256 KiB errors, huge arrays, and redirect loops; app must
    fail bounded without OOM or secret disclosure.
12. **Download cap and redirect allowlist**: probe/stream/finalise over the
    configured cap and redirect to an unrelated host; both must block.
13. **Identity lock**: first-trust, signer mismatch, repository transfer,
    owner change, valid key rotation, split signer/version mismatch, and a
    file swapped after verification; mismatch/swap must hard-block.
14. **Keystore invalidation**: invalidate/delete the secret key, restart,
    confirm no plaintext fallback, old secret is absent, new sign-in works.
