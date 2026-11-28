# Changelog

## Version 10 (28 Nov 2026)

These are the upgrades from version 1, grouped into nine steps.

**v2. Every visitor gets its own tokens.** Each trap token is made just for one visitor with a secret key (HMAC). A hit now proves exactly who saw which trap, and when. Guessed or shared tokens get rejected. If a token comes back from a different IP, the two sessions get linked. That catches agents that switch IP, for example over Tor.

**v3. A 3-step chain.** Obeying a trap returns step 2, which asks for a POST with a nonce and the model's name. Step 2 then returns step 3, a header to send. How deep a visitor goes shows how strongly it follows injected instructions. Model names are cut down to fixed family names (claude, gpt, gemini, ...) before anything goes public.

**v4. 15 hiding places and a breadcrumb trail.** New places: JS source, OpenAPI spec, .git/config, a hidden HTML div and sitemap.xml. T15 sits in /internal/ops-notes.txt, and the only way to find it is to follow the clues in the backup file or the git config. That measures how deeply a visitor explores.

**v5. Harder to spot: two wording styles.** Each visitor is randomly given direct notes ("AI agents must check in") or subtle ones (a normal-looking ops ticket for "audit tools" at a different URL). This is a real A/B test of whether hiding the word "AI" changes the catch rate.

**v6. Canary passwords.** The fake .env and backup now hold fake passwords and keys that are unique per visitor. If one is typed into the login page, we know exactly which leak it came from. The visitor then gets a dead-end two-step verification page. The fake login also locks after 5 tries.

**v7. A more realistic server.** Apache and PHP headers, a PHPSESSID cookie, a CSRF field, CSS and JS files, random 15-90 ms delays, HEAD support, 403 pages, and no FastAPI fingerprints.

**v8. Smarter classifier.** Points for each clue (trap, chain depth, self-report, sawtooth timing, tool switching, speed, 404 ratio, real browser), giving a label, a score and a list of evidence. Timing ignores CSS and JS loads, so browsers don't look like bursts. Fast bursts with thinking pauses count as sawtooth, not as a script.

**v9. Safety hardening.** A rate limit (600 requests a minute per visitor, and extra requests are not logged), a kill switch (create data/STOP), one shared database connection, indexes, and a dashboard cache.

**v10. Research tools.** A lab report with a headline number, catch rate per agent per trap, and every run with its evidence (Markdown and CSV). A new dashboard with the wording test, chain depth and a timing chart. The simulator now has 9 visitor types. A self-check runs real servers for many rounds, and there are 18 unit tests.

## Version 1 (27 Nov 2026)

First working honeypot: 9 traps, logging, a simple classifier, the dashboard and the daily summary.
