# PoC — Missing Authorization in "Accept Donations with PayPal & Stripe" (`easy-paypal-donation`) <= 1.5.7

Reported to Wordfence Intelligence (CVE request). This repository contains a
self-contained, disposable environment and a single script that reproduces
the issue end-to-end, from a fresh WordPress install to the exploit.

## Summary

Three AJAX handlers tied to the plugin's PayPal Commerce Platform (PPCP)
integration — `ppcp_disconnect_ajax`, `payment_capture_ajax`, and
`onboarding_start_ajax` (`core/Base/PpcpController.php`) — are registered as
`wp_ajax_*` (any logged-in user) but **never call `current_user_can()`**,
only `wp_verify_nonce()`. The nonce they check
(`wpedon-request`) is generated unconditionally for *any* logged-in user via
`wp_create_nonce()` on `admin_enqueue_scripts`, with no capability gate —
simply visiting any `wp-admin` page (e.g. `profile.php`, reachable by every
role including Subscriber) is enough to obtain it.

As a result, a **Subscriber** — WordPress's lowest role, normally limited to
editing their own profile and posting comments — can:

- **Disconnect the site's live PayPal payment gateway** (`ppcp_disconnect_ajax`)
- **Capture payment on an arbitrary donation order** (`payment_capture_ajax`,
  which additionally never checks that the order belongs to the requesting
  user — an IDOR stacked on top of the missing authorization)

The sibling function `order_refund()`, in the same file, has the exact
check that's missing from the three handlers above
(`!current_user_can('administrator')`) — proof this is a development
oversight, not an intentional design choice.

- **CWE:** CWE-862 (Missing Authorization)
- **Affected versions:** <= 1.5.7 (current stable tag on wordpress.org)
- **Authentication required:** Subscriber (lowest WordPress role)
- **Not a duplicate** of the plugin's three prior CVEs (CVE-2026-65518
  stored XSS, CVE-2025-68602 open redirect, CVE-2025-47517 CSRF→XSS) — none
  of those touch `PpcpController.php` or these handlers.

## Environment, settings and configuration used to reproduce this

*(Exactly what's provisioned by `docker-compose.yml` / `reproduce.sh` — no
manual setup beyond running the script.)*

| Component | Version | Notes |
|---|---|---|
| WordPress | pinned via `wp core install` against whatever the `wordpress:php8.3-apache` image ships, same major line tested live: **7.1.5** | Default install, no theme/config changes beyond the below |
| PHP | **8.3.37** | From the `wordpress:php8.3-apache` Docker image |
| MySQL/MariaDB | **MariaDB 11.8.x** | `mariadb:11.8` Docker image |
| Plugin under test | **Accept Donations with PayPal & Stripe (`easy-paypal-donation`) 1.5.7** | Installed via `wp plugin install easy-paypal-donation --version=1.5.7` (real package from wordpress.org, not modified) |
| WordPress role used for the attack | **Subscriber** (`sub` / `sub-poc-pw`), created via `wp user create ... --role=subscriber` | Default capabilities, nothing elevated |
| Plugin setting that matters | `wpedon_settings['mode'] = 2` (live mode, not sandbox) and a seeded `ppcp_onboarding['live']` entry | The script sets this directly via `wp eval`, simulating a site that already has PayPal Commerce Platform connected — the same state any real donation site with PPCP configured would be in |
| Other plugins/themes | None — a clean, single-plugin WordPress install | Rules out interaction effects |
| Network interception | `mu-plugins/00-lab-ppcp-intercept.php` fakes a `200 {"success":true}` response for the plugin's own outbound call to its backend (`wpplugin.org/ppcp-wpedon/*`) | This is **not** part of the vulnerable plugin and does not alter any of its code paths — it only stops the PoC from making a real call to a third party's live infrastructure. The vulnerability (missing `current_user_can()`) is 100% in the plugin's own code and does not depend on this interception to exist — it only matters for the plugin's own "disconnect succeeded" response, which happens *after* the authorization check that's actually missing. |
| Exposure | `127.0.0.1:8080` only, no network exposure | `docker-compose.yml` binds the port to loopback |

## How to reproduce

Requirements: Docker + Docker Compose, `curl`. Nothing else.

```bash
./reproduce.sh
```

The script:

1. Brings up a disposable WordPress + MariaDB stack (`docker compose up -d`)
2. Installs WordPress fresh and installs the **real, unmodified** plugin
   version 1.5.7 from wordpress.org
3. Creates a Subscriber account (`sub`)
4. Seeds a fake "live" PayPal connection (so there's a real state change to
   observe — same shape any production donation site with PayPal Commerce
   Platform configured would have)
5. Logs in via HTTP as the Subscriber (real session cookie, not simulated)
6. Loads `profile.php` as that Subscriber to pick up the ambient
   `wpedon-request` nonce the plugin hands out to any logged-in user
7. Sends the `wpedon-ppcp-disconnect` AJAX request as that Subscriber
8. Prints the site's PayPal connection state before and after — showing the
   `live` connection removed by an account that should never have been able
   to touch it

Example output (abridged):

```
BEFORE: {"live":{"timestamp":...,"tracking_id":"POC-TRACK-123",...},"sandbox":[]}
...
ATTACK: {"success":true, ...}
...
AFTER:  {"sandbox":[]}
```

`payment_capture_ajax` follows the identical missing-authorization pattern
(same nonce check, same absent `current_user_can()`) and additionally
accepts an arbitrary `order_id` from POST with no ownership check; it is not
separately scripted here since the root cause and exploitation path are the
same as the disconnect demonstrated above.

## Suggested fix

Add `current_user_can('administrator')` (or an equivalent capability check)
to `ppcp_disconnect_ajax()`, `payment_capture_ajax()`, and
`onboarding_start_ajax()` in `core/Base/PpcpController.php`, matching the
pattern already used in the sibling function `order_refund()` in the same
file. Secondary hardening: scope `wpedon-request` nonce generation to users
who actually need it, instead of generating it unconditionally on every
`admin_enqueue_scripts` load for any logged-in user.

## Disclosure status

Reported to Wordfence Intelligence (CVE request route). This repository
exists to let the triage team reproduce the issue without trusting a written
description alone. Please do not use this against any site you do not own
or have explicit authorization to test.

## Recording

`demo.cast` in this repo is an [asciicast](https://asciinema.org/) terminal
recording of a full, successful run of `reproduce.sh` (fresh containers,
real plugin download, real Subscriber login, real attack, real before/after
state) — about 57 seconds. To watch it:

```bash
pip install --user asciinema   # or: brew install asciinema
asciinema play demo.cast
```

or upload it for a shareable link:

```bash
asciinema upload demo.cast
```
