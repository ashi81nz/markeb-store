> Historical document (pre-v67); kept for traceability, not current status.

# Markeb Store v62 — Functional Bug Audit for v63

- **Audited build:** v62 (`AndroidManifest.xml`, `versionCode="62"`, `versionName="1.0"`, package `com.markeb.store`)
- **Source root:** `~/workspace/github-store-manual-build`
- **Date:** 2026-12-15 (Asia/Tehran)
- **Scope requested:** legal/region gate, official channel, assistant, search, patched-section scroll, settings search, crashes, threading, NPEs.
- **Method:** static source audit only. No device/emulator run was performed for this report, so nothing below should be read as device-verified. Line numbers refer to the v62 source tree as audited; `MainActivity.java` alone is 33,961 lines of 54,051 Java lines total.
- **Target device context:** Samsung Galaxy A05s, Android 15. UI-thread list rebuilds, unbounded threads, and repeated network fan-out are therefore treated as real functional risks, not cosmetic issues.

## Severity and confidence

- **P0** — privacy/security-relevant wrong behavior, data loss, or a core flow that can trap the user.
- **P1** — core feature broken, fake/misleading control, wrong results, or likely jank/rate-limit burn on the target phone.
- **P2** — noticeable wrong behavior in a secondary path, stale state, or recoverable confusion.
- **P3** — minor inconsistency, dead code, or polish that still contradicts “everything real and working”.
- **Confidence: High** = directly visible in code. **Medium** = code path is real but symptom depends on timing/device/server data. **Low** = plausible, needs the device test matrix at the end.

## Executive summary — fix these first

1. **Assistant “Answer locally” can still send externally (P0).** The consent dialog restores the external AI mode on the UI thread immediately, while the worker thread reads the mode asynchronously (`MainActivity.java:19315-19345`).
2. **Channel Refresh and Search are fake controls (P1).** Refresh only re-renders cache (`MainActivity.java:4122-4132`); Search opens channel info (`MainActivity.java:4221-4225`). Join/Discuss/Post are not pinned and sit below the whole feed (`MainActivity.java:4191-4261`).
3. **Search normalization destroys exact queries (P1).** `normalizeAssistantText()` collapses repeated letters and punctuation, so `hello→helo`, `owner/repo→owner repo`, `node.js→node js`, `C++→c` (`MainActivity.java:20283-20317`, used at `MainActivity.java:8493-8526`).
4. **Assistant composer is not pinned and history is not re-rendered (P1).** Chat, chips, and composer share one scroll column (`MainActivity.java:18936-19095`); reopening shows only a greeting although the transcript still exists. Clear-chat corrupts the back stack (`MainActivity.java:18953-18959`).
5. **Patched section auto-searches three sources on every rebuild (P1).** `buildMoreSourcesColumn()` unconditionally runs a Morphe search (`MainActivity.java:33459`); no cache, TTL, generation guard, or cancellation. Top-level scroll itself is fixed — see “Verified fixed”.
6. **Region gate errors are off-screen and the list rebuilds ~250 rows per keystroke (P1).** Status text sits after the full country list while Continue is pinned (`MainActivity.java:6694-6900`).
7. **Backup import does not reset AI consent where it is read (P0/P1).** Import writes `ai_consent_given=false` to main prefs (`Store.java:541-556`) but the key is sensitive and read from `github_store_sensitive` (`Store.java:63-108`, `Store.java:432-479`).
8. **Deleted channel posts come back (P1).** Delete closes the issue (`MainActivity.java:4040-4055` approx.), but fetch requests `state=all` and never checks `issue.state` (`MainActivity.java:4752-4836`; `GitHubApi.java:949-966`, `GitHubApi.java:1457-1471`).
9. **Async races are systemic (P1).** Search, F-Droid, patched search, channel fetch/translation, assistant, and See All pagination lack a consistent generation-token + current-screen check + cancellation pattern.
10. **Navigation failure handling can blank the screen or exit the app (P1).** `setScreen()`/`goBack()` swallow throwables after mutating state (`MainActivity.java:892-948`).
11. **Settings search mostly opens the top of Settings (P1).** Many of the 42 entries do not deep-link/scroll/highlight, and the render cap of 40 silently hides the last entries (`MainActivity.java:13953-14043`).
12. **Lifecycle leaks (P2).** No `onDestroy()` in `MainActivity`; motion listener can be replaced without unregistering the previous one (`MainActivity.java:10297-10332`); crash handler re-wraps itself on every `buildRootUi()` (`MainActivity.java:1774-1801`).

---

## 1. Legal gate, region gate, persistence

### GATE-01 — Accept/Continue can trap the user on a disabled gate (P1, Medium)
- **Where:** `MainActivity.java:6542-6600` (legal accept), `MainActivity.java:6838-6880` (region Continue), `buildRootUi()` gate checks around `MainActivity.java:7847-7860`.
- **Observed:** the accept path disables the button and clears `legalGateActive` before rebuilding the root UI. If `buildRootUi()` throws, the user stays on a disabled gate with no retry. Region Continue follows the same pattern.
- **Fix:** rebuild first / keep a retry path; only clear gate-active state after the new root is attached; show a recoverable error with “Try again”.

### GATE-02 — “Save failed” can still pass on next launch (P2, High)
- **Where:** `Store.java:152-183` (legal acceptance), `Store.java:267-282` (region completion).
- **Observed:** legal acceptance may commit and then fail read-back/hash verification, so UI says saving failed while the next launch passes. Region completion commits `"region"` to main prefs first, then `region_gate_done_v53` to sensitive prefs; if the second commit fails, UI reports failure but `regionGateRequired()` later migrates/bypasses because a region exists.
- **Fix:** make each gate transition atomic from the UI’s point of view: verify before committing the value the next launch trusts, or roll back on verification failure, and make UI copy match the durable state.

### GATE-03 — Any existing region value bypasses the region gate (P2, High)
- **Where:** `MainActivity.java:6640-6655`; `Store.java:267-276`.
- **Observed:** any non-empty `"region"` migrates, even an invalid code; the return value of `markRegionGateDoneForExistingRegion()` is ignored, so a repeatedly failing mark is retried every launch while the gate is still bypassed. `completeRegionGate()` accepts any `[A-Z]{2}`, not a real ISO country.
- **Fix:** validate against the country list; surface/log migration-mark failure; do not treat arbitrary strings as a completed mandatory gate.

### GATE-04 — Captcha and lockout state do not survive recreation (P2, High)
- **Where:** `MainActivity.java:10352-10361`; manifest `configChanges="orientation|screenSize|keyboardHidden"` only.
- **Observed:** saved state contains terms/robot checked, legal scroll, region selection/scroll — but not captcha code, math question/answer, typed input, attempt count, or lockout deadline. Locale, font-scale, density, and dark-mode changes can recreate the activity, regenerate the captcha, and reset the lockout. Robot-checked is restored while the code changes, which is inconsistent UX.
- **Fix:** persist attempt count + lockout deadline durably; either restore the same challenge or deliberately reset robot-checked with a clear message.

### GATE-05 — Gate language switch and refresh lose typed input / churn the code (P3, High)
- **Where:** `MainActivity.java:6235-6255` (language re-render), `MainActivity.java:6385-6412` (refresh/math toggle).
- **Observed:** language switching rebuilds the whole gate and loses typed captcha input. Refresh during lockout generates a new code while verification remains locked; attempt count/lockout are not reset, which is correct for security but confusing in UI.
- **Fix:** preserve typed input across language re-render; disable refresh during lockout or explain that the new code cannot be used yet.

### GATE-06 — Region list rebuild jank on Galaxy A05s (P1, Medium)
- **Where:** `MainActivity.java:6694` onward; `rebuildList` at `MainActivity.java:6785-6835`.
- **Observed:** roughly 250 country rows are recreated — backgrounds, ripples/gradients, listeners, press feedback — on every search keystroke and every selection, on the UI thread.
- **Fix:** reuse row views or use a recycling list; debounce search; update only the selected/unselected rows on selection.

### GATE-07 — Region status/error text is below the fold (P1, High)
- **Where:** `MainActivity.java:6694-6900`.
- **Observed:** the status `TextView` is inside the scroll column after the full country list, while Continue is pinned below the scroll view. “Choose a region first” and “Region could not be saved” are therefore likely invisible. A toast only partially covers the first case.
- **Fix:** pin status directly above Continue, outside the scroll column.

### GATE-08 — Region search normalization is weak for Persian/Arabic input (P2, High)
- **Where:** region search in `MainActivity.java:6785-6835`.
- **Observed:** matching lowercases with `Locale.US` only. It does not normalize ي/ی, ك/ک, ة/ه, ZWNJ, diacritics, or Arabic-Indic digits, and has no multi-word/order-insensitive matching.
- **Fix:** share one well-tested Persian/Arabic normalizer (without the letter-collapsing bug in SEARCH-01) across region search, settings search, and assistant matching.

### GATE-09 — Gate scroll listener overwrite and double padding (P3, High)
- **Where:** `scrollWith()` around `MainActivity.java:1480`; legal gate `MainActivity.java:6613-6620`; region gate `MainActivity.java:6893-6900`.
- **Observed:** both gates call `scrollWith(col)` and then overwrite its scroll listener, removing bottom-bar shrink behavior and showing fragile listener ownership. Gate columns also set padding that `scrollWith()` adds to again.
- **Fix:** let `scrollWith` accept an additional listener instead of overwriting; set padding in one place.

### GATE-10 — Region gate is not screenshot-protected like the legal gate (P3, Medium)
- **Where:** `showLegalGate()` around `MainActivity.java:6193-6194`; `showRegionGate()` around `MainActivity.java:6694`.
- **Observed:** legal gate sets `FLAG_SECURE` directly; region gate calls `applySecureFlag()`, which clears the flag when global `secure_screens` is false. This may be intentional, but it is inconsistent for two mandatory first-run gates. If legal rebuild fails, secure-flag state can also remain inconsistent.
- **Fix:** decide one policy for first-run gates and apply it in both, including the rebuild-failure path.

### GATE-11 — Sensitive-pref classification by substring is fragile (P2, Medium)
- **Where:** `Store.java:63-108`, `Store.java:432-479`.
- **Observed:** `isSensitivePrefKey()` uses broad substrings such as `"pin"`, `"token"`, `"secret"`, `"password"`, `"api_key"`. A future ordinary key containing one of those substrings will silently move to the sensitive file; any direct main-prefs access for that key then splits reads from writes. This exact class of bug already caused the v58–v60 gate failure.
- **Fix:** explicit allowlist of sensitive keys; add a regression test that every key written directly to main prefs is read from main prefs.

### GATE-12 — Backup import does not reset AI consent where it is read (P0, High)
- **Where:** `Store.java:541-556`; sensitive routing `Store.java:63-108`, `Store.java:432-479`.
- **Observed:** import writes `ai_consent_given=false` into main `prefs`, but normal reads resolve the key to `github_store_sensitive`. The intended “restoring a backup never restores consent” therefore does not affect the value actually read; existing consent can survive import.
- **Fix:** write through `prefsFor("ai_consent_given")` (or the normal setter), and audit every other direct `prefs.edit()` in import/export for the same mismatch.

### GATE-13 — Store caches are per-instance and not thread-safe (P2, Medium)
- **Where:** `Store.java:64-66`, `Store.java:765-807`, `Store.java:824-887`, `Store.java:1105-1107`; instances created at `MainActivity.java:7814`, `AppJobs.java:44`, `AppJobs.java:110`.
- **Observed:** saved-apps/links/favourites caches live on each `Store` instance with unsynchronized read-modify-write. Background jobs and UI can hold different instances, see stale lists, and overwrite each other’s updates. `getSavedApps()` also returns the live parsed list on first load but a copy afterwards, and `saveApp()` mutates `SavedApp` objects shared with the cache.
- **Fix:** one process-wide store or synchronized static caches with invalidation; always return defensive copies including element copies where mutation is possible.

### GATE-14 — Disk repo cache is non-atomic and unbounded (P3, Medium)
- **Where:** `Store.java:332-381`.
- **Observed:** cache files are written in place with no temp-file/rename, no entry-count or total-size eviction, and age is derived from file mtime (clock changes distort TTL). Concurrent write/read/clear can produce torn JSON; parse failure then looks like “no cache”.
- **Fix:** write to temp + rename; cap total bytes with LRU eviction; store the fetch timestamp inside the file.


---

## 2. Official channel

### CHAN-01 — Refresh and Search controls are fake (P1, High)
- **Where:** menu refresh `MainActivity.java:4122-4132`; search button `MainActivity.java:4221-4225`.
- **Observed:** “Refresh posts” only runs `renderChannelAgain`, re-rendering cached posts; it never calls `channelFetch()`. The button labelled/described as channel search opens `openChannelInfo()`.
- **Fix:** refresh must fetch (with in-flight guard, CHAN-09); search must open a real in-channel search over cached posts, or be removed/relabeled.

### CHAN-02 — Channel action bar is not pinned (P1, High)
- **Where:** `openChannel()` `MainActivity.java:4099`; feed/actions `MainActivity.java:4191-4261`.
- **Observed:** Join/Discuss/Search/Post are added inside the scrolling column after the feed. With many posts the user must scroll to the very bottom to join, discuss, or post — the opposite of the Telegram behavior this screen imitates. The top bar (`MainActivity.java:4103-4145`) contains only Back/spacer/menu despite its comment; avatar/name/subscribers live in a separate card below.
- **Fix:** pin the action bar below the scroll view; put avatar/name/subscriber count in the top bar.

### CHAN-03 — Deleted (closed) announcement posts reappear (P1, High)
- **Where:** delete `MainActivity.java:4040-4055` approx.; fetch `MainActivity.java:4752-4836`; `GitHubApi.java:949-966`, `GitHubApi.java:1457-1471`.
- **Observed:** delete closes the GitHub issue, but fetch lists issues with `state=all` and never checks `issue.state`, so the closed announcement is fetched and shown again. Label matching also uses substring `contains` on a comma-joined string, so labels like `not-announcement` or `pinned-old` would match.
- **Fix:** skip `closed` announcements (or fetch `open` and handle profile issues separately); compare whole label tokens.

### CHAN-04 — Back/navigation grows stale channel copies (P2, High)
- **Where:** Back at `MainActivity.java:4111`; channel/info transitions throughout `MainActivity.java:3700-4300` approx.; `renderChannelAgain` field `MainActivity.java:2923`.
- **Observed:** channel Back always calls `showTab(0)`, clearing the stack and losing the originating tab/scroll. Info↔channel transitions push new screens instead of popping, filling the 24-screen stack with stale copies. Async translation/reaction/vote completions render through the single mutable `renderChannelAgain`, which can target a detached or superseded feed.
- **Fix:** pop to the previous screen; bind render callbacks to a feed generation and ignore completions for superseded feeds.

### CHAN-05 — Discuss opens the first cached announcement, not a discussion (P2, High)
- **Where:** `MainActivity.java:4233-4246`.
- **Observed:** Discuss opens comments for the first announcement found in cache — not necessarily the latest post or a general discussion thread. With no announcement it opens channel info instead.
- **Fix:** open the latest post’s comments or a dedicated discussion issue; label the button with what it actually opens.

### CHAN-06 — Full-feed UI-thread re-render on every interaction (P1, Medium)
- **Where:** `channelRenderFeed()` `MainActivity.java:4293` onward.
- **Observed:** every render rebuilds up to 60 posts on the UI thread: translation-cache JSON parsing + SHA-256 per post, language scan, hashtag/media/link regexes, reaction parsing with multiple pref reads, poll parsing, and many new views. Reactions, saves, votes, translation completion, join/mute all trigger it. Expect scroll jank and scroll-position jumps on the Galaxy A05s.
- **Fix:** update only the changed post card; cache parsed translation/reaction data; keep scroll position explicitly across re-renders.

### CHAN-07 — Pinned reordering breaks date grouping; “new posts” divider can mislead (P2, High)
- **Where:** `MainActivity.java:4309-4312`, `MainActivity.java:4333-4346`.
- **Observed:** pinned posts are moved before all unpinned posts, then date dividers are emitted in that reordered sequence, so grouping can be non-chronological/repeated. The “new posts from here” divider can appear before an old pinned post that simply was not in the seen-ID set. A pinned post also appears both in the pinned bar and as a full bubble.
- **Fix:** keep the feed chronological; show pinned only in the pinned bar (tap scrolls to the post), and compute the new-posts divider on chronological order.

### CHAN-08 — View counts are fake and inflate on every open (P2, High)
- **Where:** `MainActivity.java:4466-4480`.
- **Observed:** every rendered non-sample post increments its local view count when the channel opens, whether or not the user scrolls to it; reopening clears `channelViewedThisOpen` and counts all posts again.
- **Fix:** count a view only when the post actually becomes visible, once per post per day at most — or remove the counter rather than showing invented numbers.

### CHAN-09 — Fetch has no in-flight guard, generation, TTL, or cancellation (P1, High)
- **Where:** `channelFetch()` `MainActivity.java:4724-4880`.
- **Observed:** repeated opens/triggers run concurrent fetches; an older completion can overwrite a newer cache/render. Fetch is releases + first 50 issues (all states) + one reaction-list API call per announcement sequentially + repo details (`MainActivity.java:4733-4846`): an N+1 pattern that is slow and burns GitHub rate limit, with per-post failures swallowed so counts silently stay incomplete. Only the first issue page is read, so tickets/reports/acceptance records can push announcements out; releases are only the first 30 (`GitHubApi.java:512-533`).
- **Fix:** single-flight fetch with generation token and TTL; page issues until announcements are exhausted or filter by label server-side; fetch reactions lazily for visible posts only.

### CHAN-10 — Partial fetch failure destroys cache and still toasts success (P1, High)
- **Where:** `MainActivity.java:4750`, `MainActivity.java:4837`, `MainActivity.java:4848-4871`.
- **Observed:** releases succeed but issues fail → non-empty list replaces cache and announcements vanish (and vice versa). Both fail → cache is preserved but a manual fetch still toasts “Channel posts refreshed”, because inner exceptions are swallowed and the outer catch is never reached.
- **Fix:** track per-source success; merge with cache instead of replacing on partial failure; toast the real outcome.

### CHAN-11 — Seen-marking and notifications fire for unseen posts / while in channel (P2, High)
- **Where:** `MainActivity.java:4848-4871`.
- **Observed:** after fetch, `channelMarkSeen(channelCachedPosts())` marks everything seen even if the user navigated away or never scrolled. The header unread count is rendered before mark-seen, so it can still show unread until the next render. A new-post notification can fire while the user is already looking at the channel.
- **Fix:** mark seen only for posts actually displayed in the current screen; re-render header after marking; suppress notification when channel is foreground.

### CHAN-12 — Notification tap can create a second activity instance (P2, Medium)
- **Where:** `channelNotify()` `MainActivity.java:4882-4918`; manifest has no `launchMode`.
- **Observed:** the notification intent has no `FLAG_ACTIVITY_CLEAR_TOP`/`SINGLE_TOP`; with standard launch mode, tapping can create a duplicate `MainActivity` with its own store/executors/UI, and Back returns to the old instance. Check other notification intents for the same pattern.
- **Fix:** `singleTop`/`singleTask` or explicit intent flags + `onNewIntent` routing to the channel.

### CHAN-13 — Auto-translation cap resets every render and saturates the pool (P1, Medium)
- **Where:** `MainActivity.java:4296`, `MainActivity.java:4392-4454`, `channelStartTranslation()` `MainActivity.java:3172-3195`.
- **Observed:** the 10-translation cap is per render, not per channel open. Each completion triggers a full re-render, which starts the next batch, until potentially all 60 posts are translated — saturating the 4-thread background pool and causing repeated full-feed rebuilds.
- **Fix:** cap per channel open/session; translate visible posts first; update single cards on completion.

### CHAN-14 — Translation state threading and cache contention (P2, High)
- **Where:** `MainActivity.java:2940-2941`, `channelCachedTranslation()`/`channelSaveTranslation()` around `MainActivity.java:3000-3200`.
- **Observed:** `channelTranslateFailed` is a plain `HashSet` accessed from UI and background threads unsynchronized. Translation cache read/save synchronize on `MainActivity` and parse/rewrite the whole JSON; rendering calls this per post on the UI thread, blocking it and contending with background saves.
- **Fix:** concurrent set or single-thread confinement; in-memory parsed cache with debounced persistence.

### CHAN-15 — Translation chunking mangles structure; language detection misclassifies (P2, Medium)
- **Where:** `MainActivity.java:3093-3123`; detection `MainActivity.java:2957-2985`.
- **Observed:** any chunk failure fails the whole field; blank-line paragraph structure collapses; long URLs/code/hashtags can be split mid-token at spaces or hard 420-char cuts. Script-based detection can confuse Persian/Arabic and classify Spanish/Portuguese/German/French as English; mixed title/body languages are not handled per field.
- **Fix:** preserve paragraph breaks explicitly; never split URLs/code spans; detect per field with a better classifier or the post’s declared language.

### CHAN-16 — Long posts are truncated with no way to read them (P2, High)
- **Where:** display truncation `MainActivity.java:4364`; cache truncation `channelSaveCache()` `MainActivity.java:2884-2900`.
- **Observed:** body display cuts at 2,500 chars with ellipsis and no expand; cache keeps only 4,000 chars; translation also cuts at 2,500. Editing a post (`MainActivity.java:3997-4038`) starts from the truncated cached body, so saving an edit can permanently truncate the original issue. Poll/media markers are shown raw in the editor and scrubbing can alter intended text.
- **Fix:** “Show more” expansion; fetch the full issue body before editing; keep raw markers out of the editable text or warn before saving a shortened body.

### CHAN-17 — Poll votes duplicate; reactions cannot be undone (P2, High)
- **Where:** `channelVote()` `MainActivity.java:3976-3995`; reactions `MainActivity.java:3306-3416`, `MainActivity.java:4482-4518`.
- **Observed:** a signed-in vote posts a new “Vote: …” comment every tap, with no local dedupe before posting; changing your vote adds another comment, so counts that tally comments double-count. Reactions always set local state true with no toggle/unreact; a local-only reaction can display a pill with count 0; the user can add every reaction type with no removal path.
- **Fix:** one vote comment per user (edit/delete previous), disable while posting; reaction tap toggles and calls the delete-reaction API when real.

### CHAN-18 — Channel profile sync: older profile can overwrite newer; avatar decode on UI thread (P2, Medium)
- **Where:** `MainActivity.java:4751-4774`; avatar decode `MainActivity.java:4156-4164` and channel info `MainActivity.java:3715-3719`.
- **Observed:** all `[ChannelProfile]` issues are processed in list order without stopping at the newest, so an older profile can overwrite name/avatar; the synced name overwrites the local developer name on every fetch; avatar URL is accepted from any `photo=https://` line. Avatar bitmaps are decoded full-size on the UI thread with no bounds/sampling (jank/OOM risk), and `setClipToOutline(true)` without an outline provider may not clip circularly.
- **Fix:** apply only the newest profile issue; decode sampled bitmaps off the UI thread via `ImageLoader`.

### CHAN-19 — Hashtag row overflow; emoji UI icons (P3, Medium)
- **Where:** `MainActivity.java:4528-4545`; emoji buttons/pills across channel and assistant (`MainActivity.java:19012`, `MainActivity.java:19023`, `MainActivity.java:19066`).
- **Observed:** up to six hashtag buttons sit in a non-scrolling horizontal row that can clip on narrow screens/large fonts. Emoji glyphs are used as UI icons, contrary to the standing design rule.
- **Fix:** horizontally scrollable/wrapping hashtag row; use the app’s icon drawables.

---

## 3. Assistant

### AST-01 — “Answer locally” consent race can send the question externally (P0, High)
- **Where:** `MainActivity.java:19315-19320`, worker start `MainActivity.java:19341`, mode read around `MainActivity.java:19345`.
- **Observed:** the negative consent button sets `ai_mode="local"`, calls `sendAssistantMessageConfirmed()`, then immediately restores the previous external mode on the UI thread. The worker thread reads `aiMode()` asynchronously; if the restore wins the race, a question the user explicitly kept local is sent to the external AI.
- **Fix:** pass the chosen mode as an immutable parameter into the worker; never mutate global mode for a one-off choice. Add a regression test.

### AST-02 — Composer not pinned; history not re-rendered on reopen (P1, High)
- **Where:** `openAssistant()` `MainActivity.java:18936-19095`.
- **Observed:** tools, chat, suggestion chips, and composer are all in one scrolling column, so as the chat grows the input/send/mic/attach controls move below the fold. Reopening the assistant does not re-render `assistantTranscript` — only a greeting/proactive bubble appears — although the transcript still exists for export/external context, so it looks like history loss.
- **Fix:** pin composer below the scroll view (test with keyboard open); re-render the transcript on open.

### AST-03 — Clear-chat corrupts the back stack (P1, High)
- **Where:** `MainActivity.java:18953-18959`; same `navStack.poll()` pattern at `MainActivity.java:14626`, `16017`, `23176`, `23386`, `23394`, `23408`, `23851`, `26702`, `26716`, `29296`, `32755`, `32811`, `32822`, `32828`, `32984`, `33095`.
- **Observed:** clear-chat polls the previous screen off the stack, then `openAssistant()` pushes the old assistant screen; Back from the new assistant returns to the old cleared assistant and the original origin screen is lost. The other `poll()` call sites need the same audit as a class.
- **Fix:** replace-in-place navigation primitive (`setScreen(..., push=false)`) instead of poll+push hacks.

### AST-04 — No in-flight guard: unbounded threads, out-of-order replies, shared mutable state (P1, High)
- **Where:** fields `MainActivity.java:18858-18863`; send flow `MainActivity.java:19328-19427`; transcript mutation `MainActivity.java:19330`, `MainActivity.java:19388-19396`; language flag `MainActivity.java:19332`, `MainActivity.java:21024`.
- **Observed:** rapid sends spawn unbounded raw threads; replies can arrive out of order. `assistantTranscript`/`assistantLastRepos` `ArrayList`s, `assistantFa`, teach state, memory/reminders are mutated concurrently; export `joinLines(assistantTranscript)` on the UI thread can throw `ConcurrentModificationException`; `ai_auto_clear` clears transcript/memory from a background thread; concurrent messages can flip reply language mid-flight.
- **Fix:** single assistant executor/queue with message sequence numbers; confine transcript mutation to one thread; snapshot for export.

### AST-05 — Normalization collapses letters and breaks its own replacements (P1, High)
- **Where:** `normalizeAssistantText()` `MainActivity.java:20283-20317`; `localAssistant()` from `MainActivity.java:21022`; `fi()` `MainActivity.java:29449-29471`.
- **Observed:** every repeated letter collapses to one (`hello→helo`, `app→ap`, `google→gogle`, `offline→ofline`, `assistant→asistant`, `need→ned`, `messenger→mesenger`). ZWNJ is replaced with space before colloquial replacements, so a replacement key containing ZWNJ such as «می‌خوام» can never match; «می خوام» is handled inconsistently. Many intent checks use raw lowercased text instead, so Arabic ي/ك, ZWNJ variants, punctuation, and colloquial spelling miss intents. The `appFinding` check containing «میخوام» (`MainActivity.java:29478-29481`) is partially dead because normalization rewrites it to «می خواهم».
- **Fix:** separate normalizers: script/ZWNJ/diacritic normalization for matching, typo handling only as a fallback; test Persian colloquial variants explicitly.

### AST-06 — Intent order and substring matching hijack specific requests (P1, Medium)
- **Where:** `localAssistant()` order from `MainActivity.java:21022`; `assistantFindApps()` `MainActivity.java:20130-20229`; `assistantFeatureIntent()` with ~138 `fi(...)` calls.
- **Observed:** conversational → correction → media → feature → knowledge → teach → memory → multi-step → compare/web → app-finding → security/settings order lets generic branches swallow specific security/settings/troubleshooting requests. `wantsApp || q.length() < 60` triggers app search for almost any short category mention. Substring false positives: `ai` in `email`/`said`/`available` (so “email app” can become AI-assistant search), `map` in `roadmap`, `book` in `facebook`; first category in list wins, not best/longest match; the user’s specific app name/qualifiers are often ignored in favor of fixed category text. Each `fi()` re-normalizes phrases with regex, so a no-match request runs the whole router repeatedly.
- **Fix:** word-boundary/token matching, longest-match scoring, specific intents before generic ones, precompiled normalized phrase tables.

### AST-07 — Voice result bypasses the assistant chat (P2, High)
- **Where:** voice button/request code 4717 `MainActivity.java:19043`; routing `MainActivity.java:10196-10206`; `megaVoiceResult()` `MainActivity.java:26384-26414`.
- **Observed:** spoken text is routed to `megaVoiceResult()`, which answers in a dialog and speaks it, without adding the exchange to the assistant chat/transcript. The dialog’s action button runs `reply.action.run()` unguarded. Pending media fields (`MainActivity.java:20496-20497`) retain detached chat views and are lost on process death.
- **Fix:** route voice input through the same send path as typed input when launched from the assistant; guard action execution.

### AST-08 — Assistant action failures are silent (P2, High)
- **Where:** `MainActivity.java:19257-19259`.
- **Observed:** action buttons swallow all exceptions, so a failed deep link/action looks like “nothing happened” — the exact failure mode behind earlier “assistant doesn’t route me” reports.
- **Fix:** toast/log the failure with a fallback destination.


---

## 4. Search, home, F-Droid

### SEARCH-01 — Typo normalization destroys exact GitHub queries (P1, High)
- **Where:** `buildFilteredQuery()` `MainActivity.java:8493-8526`; normalizer `MainActivity.java:20283-20317`.
- **Observed:** with the typo capability on, the query passes through `normalizeAssistantText()`: double letters collapse, punctuation becomes spaces, `owner/repo` becomes `owner repo`, `node.js` becomes `node js`, `C++` becomes `c`, `1.0` becomes `1 0`, quoted phrases and GitHub qualifiers are mangled. Exact-name searches for apps with double letters fail or return wrong results.
- **Fix:** never normalize a query that looks exact (contains `/`, `.`, `+`, quotes, qualifiers, digits); offer “did you mean” as a retry only after zero results.

### SEARCH-02 — “Only with releases” filter does not filter releases (P1, High)
- **Where:** `MainActivity.java:8507-8510`.
- **Observed:** the toggle appends `"android apk"` to the query text instead of checking releases. Results can still have no releases, and relevant repos without those words disappear. The filter summary also omits archived exclusion and some capability-driven filters.
- **Fix:** post-filter by release presence (or label the control honestly as a keyword boost) and list every active filter in the summary.

### SEARCH-03 — Search races: no generation, cancellation, debounce, or in-flight guard (P1, High)
- **Where:** `buildSearchScreen()` `MainActivity.java:8227`; `doSearch` `MainActivity.java:8389-8444`; auto-run on tab entry `MainActivity.java:8489`; F-Droid twin `MainActivity.java:28568`.
- **Observed:** each search spawns a raw thread; rapid searches/sort/filter changes can complete out of order and a slower earlier query overwrites newer results. Completion mutates results even after leaving the tab. `addRepoList()` builds many views on the UI thread inside `runUi`, which swallows throwables — after spinner/results were cleared, leaving blank results. Every entry to the search tab with a non-empty `lastQuery` re-runs the search; history/concept/trending chips rebuild the whole tab via `showTab(1)` instead of searching in place.
- **Fix:** generation token checked inside the UI runnable; cancel/ignore superseded searches; surface render failures with retry.

### SEARCH-04 — Sort/filter act on edited text, not the searched query (P2, High)
- **Where:** `MainActivity.java:8460-8478`.
- **Observed:** sort/filter check `lastQuery` but `doSearch` reads current input text. Edited-but-unsearched text is searched unexpectedly; cleared input with a remaining `lastQuery` shows “type something” instead of re-running the last query.
- **Fix:** one source of truth: sort/filter re-run `lastQuery`; typing alone does not change the active query.

### SEARCH-05 — Filter dialog rebuilds on every tap; “Later” does not roll back (P2, High)
- **Where:** `MainActivity.java:8542-8738`.
- **Observed:** every chip tap dismisses and recreates the dialog, resetting scroll to top with flicker. Changes mutate global filter fields immediately, so dismissing with “Later” keeps them. Clear-filters resets `filterExcludeArchived` to true rather than a neutral state.
- **Fix:** edit a draft copy inside one dialog; Apply commits, Later discards; update chips in place.

### SEARCH-06 — Main search has no pagination; input handling gaps (P2, High)
- **Where:** `GitHubApi.java:432-472` (page 1, 30 results); input handling in `MainActivity.java:8227-8489`.
- **Observed:** only the first 30 results are reachable in main search. Only `IME_ACTION_SEARCH` is handled, so keyboards sending Done/unspecified may not search. No clear button or debounced live search. The tools row scrolls horizontally with sort/filter/assistant/image chips and a potentially long filter summary, so important controls can sit off-screen with no affordance. Dead `sortRow`/`filterRow` views are created but unused (`MainActivity.java:8288-8306`).
- **Fix:** load-more pagination; accept Done as search; keep primary controls visible.

### SEARCH-07 — Result cache: unsynchronized HashMap, shared mutable lists, wrong keys (P1, Medium)
- **Where:** cache around `MainActivity.java:1048-1077`; empty-result caching `MainActivity.java:1135-1158`.
- **Observed:** the in-memory cache is a plain `HashMap` accessed from UI and background threads (corruption/lost entries possible). `cachePut()` clears the whole cache past 120 entries. Cached repo lists are mutable and shared, so one caller’s sort/filter mutates another’s results. Empty results are memory-cached for the TTL while disk cache stores only non-empty lists, so a transient empty answer sticks. The key ignores sign-in/token state, focus mode, and language. Disk cache read/parse and JSON serialization run on the caller thread.
- **Fix:** concurrent LRU cache with defensive copies; do not cache empty/error results; include result-affecting state in the key.

### SEARCH-08 — F-Droid home/updates: sequential rows, false “up to date” (P2, Medium)
- **Where:** `buildFdroidHomeScreen()` `MainActivity.java:28416`; updates `MainActivity.java:28841-28918`.
- **Observed:** six category rows load sequentially in one background task, so a slow first row delays the rest; completions fill detached bodies after source/tab changes. Category chips write the shared `lastQuery`, leaking queries between GitHub and F-Droid contexts. Updates check up to 30 favourite installed packages sequentially and swallow per-package failures; if all checks fail, the empty update list still renders as “all apps are up to date”.
- **Fix:** parallel row loading with generation checks; per-source query state; track failures separately from “no updates”.
- **Also verify:** Installed tab has a patched branch but no F-Droid branch, so with F-Droid selected it still shows the GitHub installed screen; F-Droid favourite keys (`fdroid:<package>`) share the favourites list with GitHub `owner/repo` keys and may break library/favourites/update parsing; F-Droid detail button relabels to “Install” after download but still runs the download/install flow (`MainActivity.java:28706-28838`).

### SEARCH-09 — Home rows: stale fill can overwrite; state marked done before UI succeeds (P2, Medium)
- **Where:** home row loader `MainActivity.java:12843-13071`; success fill around `MainActivity.java:12964`.
- **Observed:** the worker checks tab/alive only before processing a row; the success `runUi(() -> fillHomeRow(...))` does not re-check generation inside the runnable, so an older completion can overwrite a watchdog/retry/newer fill. Row state is marked done before the UI fill succeeds; if `fillHomeRow` throws inside `runUi` it is swallowed and the section can stay skeleton/blank with state done. Cache-first stale fill followed by fresh fill causes visible replacement/scroll jumps. The watchdog posts delayed work on row bodies that may be detached.
- **Fix:** generation check inside every UI runnable; mark done only after successful fill; keep a visible retry on fill failure.

### SEARCH-10 — See All pagination skips results and mishandles retry (P1, High)
- **Where:** `openSeeAll()` `MainActivity.java:13093-13167`.
- **Observed:** page 1 may reuse a cached home list of only 10 items (home `perPage=10`) when size ≥ 10, then “Load more” fetches page 2 at `perPage=30`, skipping ranks 11–30 entirely. Page number increments before the load succeeds, so retry after failure can skip the failed page; the error card is not removed on retry, duplicating UI. No dedupe when rankings shift between pages, no generation guard on leave/reopen, and “Load more” can remain after the last page.
- **Fix:** consistent page size from page 1; increment only on success; dedupe by full name; hide load-more on a short page.

---

## 5. Patched & more sources

### PATCH-01 — Auto-search on every rebuild burns rate limit and battery (P1, High)
- **Where:** `buildPatchedSectionScreen()` `MainActivity.java:33207-33220`; `buildMoreSourcesColumn()` `MainActivity.java:33255-33461`, auto-run at `MainActivity.java:33459`; `runMoreSourcesSearch()` `MainActivity.java:33468-33542`.
- **Observed:** building the column unconditionally searches Morphe across GitHub + GitLab + Codeberg. Home and Search patched tabs both rebuild it, so every tab/source switch re-runs three network searches with no cache, TTL, generation guard, cancellation, or dedupe. Sources run sequentially, so a slow first source delays the rest; rapid chip/search taps race and older completions overwrite newer results; completion mutates detached result views. Errors can surface as raw `String.valueOf(e.getMessage())`, including the literal text `null`.
- **Fix:** cache with TTL, single-flight + generation token, parallel sources, friendly error text.

### PATCH-02 — Results render below the fold; safety card jumps far away (P2, High)
- **Where:** layout in `MainActivity.java:33255-33461`.
- **Observed:** spinner/results sit below the info, custom-source, and search cards with no scroll-to-results; when ~60 cards load, the safety card after the results is pushed far down and content height jumps.
- **Fix:** results directly under the search card, or auto-scroll to results on load; keep the safety note above results.

### PATCH-03 — Query state not preserved; empty query silently becomes “android” (P2, High)
- **Where:** `MainActivity.java:33255-33542`.
- **Observed:** input resets to `morphe` on every rebuild; no IME search action; empty query silently searches `android` (unlike main search’s toast); whitespace handling differs between button and chip paths.
- **Fix:** preserve query across rebuilds; one normalization/empty-query behavior everywhere.

### PATCH-04 — Custom-source add pushes screens instead of replacing (P2, High)
- **Where:** `openMoreSourcesReplace()` `MainActivity.java:33463-33466`; add flow `MainActivity.java:33568-33601`.
- **Observed:** “replace” actually calls `openMoreSources()`, pushing a new screen; Back returns to the stale pre-add screen; repeated adds grow the stack and re-trigger auto-search. Duplicate adds still toast “added” and push a screen; duplicate detection is case-sensitive; past 50 sources the oldest is silently evicted.
- **Fix:** true replace-in-place; honest duplicate message; warn before evicting.

### PATCH-05 — Tracked-source storage format can crash update check (P1, High)
- **Where:** storage `MainActivity.java:33568-33589`; check-update `MainActivity.java:33640-33668`.
- **Observed:** pipe/newline-delimited records: a tag or name containing `|` or a newline corrupts parsing. `trackedSources()` accepts 2-part lines, but check-update writes `entry[2] = rel.tag`, throwing `ArrayIndexOutOfBoundsException` for such entries (caught only as a generic update-check failure). Ignore grows entries to 4 parts; check-update does not.
- **Fix:** JSON storage with a version field; migrate existing records; validate part counts everywhere.

### PATCH-06 — Tracked actions row overflow; updates tab does not check updates (P2, Medium)
- **Where:** `MainActivity.java:33633-33706`; tracked screen `MainActivity.java:33222-33249`.
- **Observed:** four ghost buttons (Check, Ignore/Undo, Open, Remove) share one horizontal row with no wrap/scroll — likely clipping in Persian, narrow screens, or large fonts. The patched/custom “updates” view shows only last-seen tags and manual check buttons; entering it does not check for updates.
- **Fix:** wrap or two-row actions; auto-check on entry with the PATCH-01 guards, or rename the tab.

### PATCH-07 — MoreSources release/link parsing edge cases (P2, Medium)
- **Where:** `MoreSources.java:34-55` (field defaults are safe empty strings — no NPE there), `latestRelease` and per-host release parsing in `MoreSources.java:160-290` approx., `parseUserLink` in `MoreSources.java:300-360` approx., `archScore`/`recommended` in `MoreSources.java:370-430` approx.
- **Observed:** prereleases are not skipped (only drafts), and the first release with APK assets among five wins even if a newer release exists without APKs; GitLab upcoming releases are not skipped; release HTML URL tag is not encoded. `parseUserLink` accepts userinfo/port, rejects `www.github.com` and SSH links, breaks on GitLab project names containing a `-` segment, rejects percent-encoded paths, and its regex admits `..` segments that flow unencoded into GitHub/Codeberg API paths. `recommended()` returns the least-bad asset even when every asset is wrong-arch (negative score) unless the caller checks; debug builds are only penalized, not excluded.
- **Fix:** skip prerelease/upcoming by default; validate link host/port/userinfo and reject dot segments; encode path segments; treat all-negative arch scores as “no compatible build”.
- **Verify on device:** variant-lock/architecture highlighting actually reorders and marks the recommended file first in the project page (`openMoreSourceProject()` around `MainActivity.java:33711`).

---

## 6. Settings search

### SET-01 — Most entries open the top of Settings, not the setting (P1, High)
- **Where:** `openSettingsSearch()` `MainActivity.java:13953-14043`; entries `MainActivity.java:13975-14016`; `openSettings()` `MainActivity.java:13287-13290`.
- **Observed:** Language, Region, Theme, Neon colour, Font, Download folder/connections, Automatic update check, Focus mode, Backup/restore, AI & privacy, Channel translation, and App self-update entries (`MainActivity.java:13977-13997`) only call `openSettings()`. There is no scroll-to-row or highlight, so the user must hunt through a very large settings screen — the same failure as the earlier “can’t find screenshot toggle” report. The screenshot entry opens `openSecurityMax()`, not the toggle itself.
- **Fix:** anchor IDs per setting; opening from search scrolls to and highlights the exact row.

### SET-02 — Render cap silently hides entries (P2, High)
- **Where:** `MainActivity.java:14030`.
- **Observed:** 42 entries exist but rendering caps at 40, so with an empty query the last two (About, Help & feedback) never appear.
- **Fix:** remove the cap or paginate with a visible “show all”.

### SET-03 — Matching is whole-query substring with weak normalization (P2, High)
- **Where:** `MainActivity.java:13946-14034`.
- **Observed:** the whole query must be a substring of the haystack, so word order matters and extra words yield no results (e.g. “screenshot block”, reversed “assistant settings” phrasing). Normalization handles Arabic ي/ك, ZWNJ removal, hyphen→space, lowercase, but not ة/ه, أ/إ/آ, ى/ی, diacritics, Arabic digits, underscores, or repeated spaces. No tokenized AND matching, fuzzy matching, or ranking; results stay in hardcoded order.
- **Fix:** tokenized AND matching over the shared normalizer from GATE-08, ranked by title match first.

### SET-04 — Coverage gaps in the index (P2, Medium)
- **Where:** entries `MainActivity.java:13975-14016` vs. settings screens from `MainActivity.java:13287` onward.
- **Observed:** likely missing or poorly indexed: account/sign-in/OAuth Client ID/token, developer mode/owner lock, channel notifications/join, source selection, variant lock, VirusTotal key, Shizuku, download threads specifically, image quality, notification toggle vs. list, auto-check interval, and many interface/accessibility options. Each should be confirmed against the actual settings screens before adding.
- **Fix:** generate the search index from the same definitions that build the settings rows, so new settings are searchable automatically.

### SET-05 — Per-keystroke rebuild, keyboard, i18n subtitle, unguarded actions (P3, Medium)
- **Where:** `MainActivity.java:13953-14084`.
- **Observed:** up to 40 `menuRow` views rebuild and every haystack renormalizes on each keystroke. Input calls `requestFocus()` (`MainActivity.java:14042`) without explicitly showing the keyboard. For non-fa/en languages the title uses `t(entry.fa, entry.en)` but the subtitle uses `t(entry.en, entry.fa)`, so the subtitle can remain Persian/untranslated. `menuRow()` runs `action.run()` without try/catch (`MainActivity.java:14055-14084`), so a failing destination crashes instead of showing the fallback card `showTab()` has.
- **Fix:** precompute haystacks; show keyboard explicitly; fix subtitle argument order; guard actions.


---

## 7. Navigation, lifecycle, crashes, threading, NPE

### NAV-01 — `setScreen()`/`goBack()` swallow failures after mutating state (P1, Medium)
- **Where:** `MainActivity.java:892-906`, `MainActivity.java:935-948`.
- **Observed:** `setScreen()` pushes the current screen before confirming the new one can attach and swallows all throwables; if `content.addView(screen)` throws after `removeAllViews()`, the user is left with blank content and no fallback. `goBack()` pops before attaching; on failure it returns false and `onBackPressed()` falls through to `super`, potentially finishing the app instead of staying. `goBack()` also does not restore `currentTab`/bottom-nav selection to match the restored screen.
- **Fix:** attach-then-commit ordering, fallback error screen, and tab state stored per stack entry.

### NAV-02 — Back stack retains 24 full view trees; tab switches lose all state (P2, Medium)
- **Where:** nav stack in `MainActivity.java:892-948`; `showTab()` `MainActivity.java:8186-8205`; source toggle `MainActivity.java:28363-28400`.
- **Observed:** retained trees hold bitmaps, `EditText`s with sensitive text, assistant chat, and large lists — memory pressure plus stale/secure-content retention. Conversely, every tab/source switch clears the stack and rebuilds from scratch, losing scroll position and transient UI state.
- **Fix:** cap retained trees by weight, clear sensitive fields on push, preserve per-tab scroll/query state in lightweight models.

### NAV-03 — Edge swipe-back and double-tap favourite misfire (P2, Medium)
- **Where:** `dispatchTouchEvent()` `MainActivity.java:954-993`; double-tap at `MainActivity.java:980`.
- **Observed:** edge swipe-back can conflict with horizontal scrollers, sliders, text selection, and chip rows; there is no `ACTION_CANCEL` reset for `swipeStartX`, so a stale start can affect the next touch sequence. The optional double-tap favourite toggles `assistantLastRepos.get(0)` on any double tap anywhere — including buttons and scrolling — favouriting/unfavouriting an unexpected repo.
- **Fix:** reset on cancel, respect child touch interception; scope double-tap to repo cards and show which repo changed.

### NAV-04 — Saved tab order and hidden tabs are fragile (P3, Low)
- **Where:** `navOrder()` around `MainActivity.java:8135-8150`.
- **Observed:** one invalid token in the saved order discards the whole order. Whether hidden-tab settings can hide the current/all tabs with no recovery path was not verified in source.
- **Fix:** parse defensively per token; guarantee at least Home/Account remain reachable.

### LIFE-01 — No `onDestroy()`; executors, handlers, dialogs, listeners leak (P2, High)
- **Where:** whole `MainActivity.java` (no `onDestroy`); executor `MainActivity.java:68-76`.
- **Observed:** background pool, raw threads, `ImageLoader` pool, `postDelayed` runnables, filter dialog, pending callbacks, and download listeners capturing views/activity are never shut down or cancelled on destroy. Repeated `buildRootUi()` creates new `Store`/`ImageLoader`/header/content/bottom-nav and re-schedules jobs/checks without shutting down the old ones.
- **Fix:** lifecycle-owned cleanup; make `buildRootUi()` idempotent or dispose the previous graph.

### LIFE-02 — Motion-highlights listener replaced without unregistering (P2, High)
- **Where:** `startMotionHighlights()` `MainActivity.java:10297-10332`; `onPause()` `MainActivity.java:10334-10349`; contrast `startLiveGlass()` `MainActivity.java:17905-17949`, which is correctly guarded.
- **Observed:** every resume creates and registers a new sensor listener and overwrites `motionListener`; `onPause()` unregisters only the latest. Any resume without an intervening pause leaks the previous listener, which keeps updating the header and draining battery.
- **Fix:** same guard as live-glass: return if a listener is already registered; null the field on unregister.

### LIFE-03 — Crash handler wraps itself on every rebuild (P3, High)
- **Where:** `installCrashHandler()` `MainActivity.java:1774-1801`, called from `buildRootUi()` around `MainActivity.java:7847`.
- **Observed:** each install captures the previous handler — which after the first rebuild is the app’s own handler — so the chain grows and one crash writes `last_crash.txt` repeatedly. `readCrashReport()` also does a single `read()` that may return a partial file. Bug-issue body truncation at 6,000 chars (`MainActivity.java:1854-1856`) can split a `%XX` escape or surrogate pair.
- **Fix:** install once per process (static guard); read in a loop; truncate before URL-encoding.

### LIFE-04 — Recreation/process death loses almost all UI state (P2, High)
- **Where:** `onSaveInstanceState()` `MainActivity.java:10352-10361`; `onActivityResult()` `MainActivity.java:10183-10282`; `onResume()` `MainActivity.java:10371-10401`.
- **Observed:** only gate state is saved. Lost on recreation: current tab, nav stack, query/filters/sort, assistant transcript/teach state/last repos, channel scroll, pending install file, pending media chat/scroll, pending device-credential callbacks, OAuth status views, download UI callbacks. Several `onActivityResult` branches assume fields/store/content are still valid after picker/process death without catching throwables.
- **Fix:** persist lightweight navigation/query/assistant state; null-check and rebind callbacks after recreation.

### THR-01 — Mixed threading model with silent task loss (P1, Medium)
- **Where:** executor/`bg()` `MainActivity.java:68-76`; ~63 `new Thread` and ~67 `bg(` sites in `MainActivity.java`; `runUi()` around `MainActivity.java:1456`.
- **Observed:** bounded pool, unbounded raw threads, sequential network chains, and UI-thread full-list rendering are mixed without a common pattern. `bg()` rejection is only logged, so a saturated/shutdown executor leaves UI in a loading state with no error/retry. The 4-thread pool can be saturated by channel translations, patched searches, dev notifications, and long API chains, starving interactive work. `runUi()` swallows every throwable, turning render bugs into blank/half-rendered screens with no signal.
- **Fix:** one task helper with generation + cancellation + error callback; reserve pool capacity for interactive work; log-and-surface `runUi` failures in debug builds at minimum.

### THR-02 — Detached-view completions and shared mutable collections (P2, Medium)
- **Where:** pattern across SEARCH-03/08/09, CHAN-04/09/14, AST-04, PATCH-01; design caches and `dp()` density cache in `MainActivity.java` header/theme code.
- **Observed:** background completions routinely mutate detached views, mark state seen/read, toast/dialog out of context, or overwrite newer screens. Unsynchronized shared state includes the search cache `HashMap`, assistant lists, channel failed-translation set, design bool/string caches (keyed by setting only, not design style — stale values possible after a design switch unless cleared elsewhere), and `Store` caches (GATE-13). `dp()` caches density once, so display/density changes in an existing activity are not reflected.
- **Fix:** generation + attachment checks before applying results; concurrent or thread-confined collections; invalidate design/density caches on configuration change.

### NPE-01 — Unguarded `store` dereferences (P2, Low)
- **Where:** `applyTheme()` `MainActivity.java:115-116`; `api()` `MainActivity.java:1173-1175`; `channelName()` `MainActivity.java:3430-3435`.
- **Observed:** these dereference `store` without a null check. The normal build path creates the store first, so this needs an early/rebuild path to trigger — but `legalGateAccepted()` (`MainActivity.java:6184`) and `jalaliDate()` (`MainActivity.java:1660-1662`) already defend against `store == null`, showing the state is considered possible.
- **Fix:** initialize `store` in `onCreate` before any theme/api use, or null-guard consistently.
- **Not an NPE:** `Store.getStringPref()` (`Store.java:119-125`) calls `v.isEmpty()` on `SecretStore.get()`, but `SecretStore.get()` returns `""` rather than null on its failure paths (`SecretStore.java:48-98`), so this is safe as written. `MoreSources.Project`/`Release` fields default to empty strings (`MoreSources.java:34-55`), and `GitHubApi.Repo` fields have safe defaults (`GitHubApi.java:50-75`); do not spend v63 effort there without a cache/import path that nulls them.

### NPE-02 — `getExternalFilesDir(null)` null path writes to a relative directory (P3, Low)
- **Where:** e.g. `MainActivity.java:7578`, `9457`, `9557`, `15408`, `21222`, `22381`, `33854`.
- **Observed:** if external files dir is unavailable, `new File((File) null, "downloads")` creates a relative path instead of crashing; downloads/models may write to an unexpected location or fail silently.
- **Fix:** one helper that falls back to internal files dir and reports failure honestly.

### MISC-01 — Date strings render without spaces (P3, High)
- **Where:** `jalaliDate()` `MainActivity.java:1666`, `MainActivity.java:1671`; `relativeDate()` `MainActivity.java:1703-1705`; `fullDate()` `MainActivity.java:1717`.
- **Observed:** `ymd[2] + "" + months[...] + "" + ymd[0]` produces `23Dec2026`; Jalali equivalent concatenates day/month/year; relative dates produce `3days ago` / Persian equivalents without a space; `fullDate` appends `(today)` with no preceding space. The doc comments show spaced output was intended.
- **Fix:** use `" "` separators; add a tiny unit test for both calendars.

### MISC-02 — Dead/stale logic that misleads maintainers (P3, High)
- **Where:** `sleepDevicePoll()` around `MainActivity.java:426-439`; `appVersionText()` fallback around `MainActivity.java:86`; `errMsg()` around `MainActivity.java:360-410`; theme condition around `MainActivity.java:147`.
- **Observed:** `sleepDevicePoll()` returns `!woke || true` — always true — so callers cannot distinguish wake from timeout. The version fallback still says `1.0 (30)` in a v62 build. `errMsg()` appends raw GitHub detail for some 403/422 errors, showing technical English in a Persian UI. The eye-comfort condition mixes `&&`/`||` without parentheses.
- **Fix:** delete or repair dead logic; derive fallback version from one constant; map server errors to localized messages; parenthesize conditions.

### IMG-01 — ImageLoader: off-thread UI touch, retry storms, memory ceiling (P1, Medium)
- **Where:** `ImageLoader.java` (444 lines): `notifyWaiters()` lines 55-68; `loadWithFallback()` lines 181-219; cache/decode/`letterAvatar()` throughout.
- **Observed:** the 3-thread pool is never shut down and retains the `Activity`; repeated `buildRootUi()` accumulates pools. `notifyWaiters()` can call `load()` from a background thread, and `loadInternal()` touches `view.setTag()`/`setImageDrawable()` before posting — UI access off the UI thread. `loadWithFallback()` ignores the failure cache, so repeated renders retry failing URLs forever; it overwrites the `ImageView` tag other code may use. The initial image host is not allowlisted (only redirects are checked), so any HTTPS host in channel/assistant/repo content is fetched. `sizedUrl()` appends avatar sizing to any `github.com/` URL and strips `s`/`size` params elsewhere. The memory cache holds 90 bitmaps by count with screenshots decoding up to 900px — potentially hundreds of MB on a low-end phone; sample size caps at 16, so extreme images still decode huge. Disk cache writes are non-atomic. `letterAvatar()` breaks on surrogate pairs/combining marks, and `Math.abs(hashCode())` is negative for `Integer.MIN_VALUE`, a rare array-index crash.
- **Fix:** lifecycle-owned loader, all view touches posted to UI, failure cache for both paths, byte-budget memory cache, atomic disk writes, `Math.floorMod` for palette index.

---

## Verified fixed / not reproduced in v62 source

- **Patched top-level scroll:** `buildPatchedSectionScreen()` wraps content in `scrollWith(col)` (`MainActivity.java:33207-33220`); tracked screen likewise (`MainActivity.java:33222-33249`); `openMoreSources()` wraps `buildMoreSourcesColumn(false)` (`MainActivity.java:33251-33253`). A scan for bare `return col;` found only `screenColumn`, `renderMarkdown`, and `buildMoreSourcesColumn` (wrapped by callers). The old non-scroll bug appears fixed at top level; remaining patched issues are PATCH-01…07.
- **Search sort chips double-parent crash:** not present in the current main search construction; the simple double-`addView` scan produced only false positives from redeclared locals. No second instance is claimed without manual verification.
- **Gate read-back checks exist:** legal/region acceptance verify persistence (their failure semantics are GATE-02, but the checks themselves are present), and sensitive-pref getters route through `prefsFor(key)`.
- **Settings search exists** with fa/en entries and a magnifier header (`MainActivity.java:13919-13937`); its problems are depth/coverage/matching (SET-01…05), not absence.
- **Live-glass sensor listener** is guarded and unregistered correctly (`MainActivity.java:17905-17962`) — use it as the pattern for LIFE-02.

## Prioritized v63 fix order

1. AST-01 (local-only consent race) + GATE-12 (AI consent reset) — privacy correctness.
2. CHAN-01/02/03 (fake refresh/search, unpinned actions, deleted posts return).
3. SEARCH-01/02 (exact-query destruction, fake releases filter).
4. AST-02/03 (pinned composer, history re-render, back-stack primitive).
5. PATCH-01/05 (auto-search storm, tracked-source crash) + SEARCH-10 (See All skips).
6. GATE-06/07 (region jank + off-screen errors).
7. SET-01/02/03 (deep links, cap, matching).
8. Shared async helper (generation/cancellation/error) applied to search, channel, patched, assistant, F-Droid — THR-01/02, CHAN-09/10/13, SEARCH-03/07.
9. NAV-01/02, LIFE-01/02/04, IMG-01.
10. Remaining P2/P3 items, then MISC-01/02 polish.

## Galaxy A05s manual test matrix (before claiming v63 fixed)

- **Gate:** fresh install; wrong captcha ×N into lockout; refresh during lockout; language switch mid-captcha; dark-mode/font-scale change on gate; region search in Persian with Arabic ي/ك; select country at list bottom; Continue with no selection; kill/reopen between legal and region gates.
- **Channel:** open with 60 posts; menu Refresh (watch network/cache change); Search button; Join/Discuss/Post reachability without scrolling; delete a post and refresh; vote twice / change vote; react then tap again; auto-translation with many foreign posts (scroll smoothness, pool starvation); Back from channel/info repeatedly; notification tap while app open and while in channel.
- **Assistant:** consent dialog “Answer locally” with external mode set (verify no network); rapid-fire 5 sends; clear chat then Back; leave and reopen (history visible?); composer with keyboard open after long chat; voice input from assistant; «میخوام مخزن بسازم», «می‌خوام مخزن بسازم», «می خوام مخزن بسازم», greeting variants; “email app”, “roadmap”, “facebook” category traps.
- **Search:** exact `owner/repo`, `node.js`, `C++`, double-letter app names; sort/filter after editing input; filter dialog scroll + “Later”; rapid query changes on slow network; offline and rate-limited states; See All load-more continuity (no missing ranks); F-Droid updates with network off (must not claim up to date).
- **Patched:** switch Home/Search/Account repeatedly (count network searches); chip race taps; add custom source then Back; duplicate add; tracked source update check incl. a legacy 2-part record; narrow-screen/Persian action row; architecture recommendation on the A05s (arm64).
- **Settings search:** empty query (About/Help visible?); “screenshot”, «اسکرین‌شات», reversed word order; every result lands on the exact row highlighted; keyboard appears on open.
- **Lifecycle:** rotation, dark mode, font scale, split-screen, process death (Don’t keep activities) on gate/channel/assistant/search; double-tap on buttons/scroll with favourite gesture on; edge swipe over chip rows; fast scrolling home/channel/search/patched with large fonts.
