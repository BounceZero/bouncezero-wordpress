=== BounceZero Email Verification ===
Contributors: bouncezero
Tags: email verification, email validation, woocommerce, contact form 7, spam protection
Requires at least: 6.0
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Real time SMTP, disposable, catch all, and MX email verification for WordPress registration, WooCommerce checkout, Contact Form 7, WPForms, and Elementor.

== Description ==

BounceZero Email Verification blocks mistyped, non existent, and disposable burner email addresses in real time across your WordPress signup, checkout, and lead capture forms before fake accounts or hard bounces pollute your CRM and transactional sender reputation.

= Supported Forms Out of the Box =

* WordPress Core User Registration
* WooCommerce Checkout and Account Registration
* Contact Form 7 (`email` and `email*` fields)
* WPForms (`Email` fields)
* Elementor Pro Forms (`Email` fields)
* Guest WordPress Comments (optional)

= Key Engineering Advantages =

* **Deterministic SMTP & MX Verification:** Checks RFC syntax, DNS MX records, disposable burner providers, role accounts, catch all control probes, and live mailbox existence without statistical guessing.
* **0 Credits Charged on Unknowns:** If a corporate mail gateway temporarily throttles or defers verification, BounceZero fails open safely so real customers are never locked out and automatically refunds the credit (`$0` charged on `unknown` verdicts).
* **Local Transient Caching:** Caches recent verdicts locally in WordPress (default `24` hours) so repeat form submissions never consume extra API credits.

== External Services ==

This plugin connects to the official BounceZero Email Verification API (`https://api.bouncezero.io/api/v1/verify`) operated by **BOUNCEZERO LTD** (Registered in England and Wales, Company No. `17153835`, UK ICO Registration `ZC132839`) **only after an administrator enters a valid BounceZero API key** under `Settings -> BounceZero`.

* **What data is sent and when:** When a visitor submits a protected registration, checkout, comment, or contact form, the submitted email address (`email`) is transmitted over HTTPS (`TLS 1.3`) to `https://api.bouncezero.io/api/v1/verify` to verify deliverability. No requests are sent until an API key is configured.
* **Terms of Service:** https://bouncezero.io/terms
* **Privacy Policy & GDPR DPA:** https://bouncezero.io/privacy

== Installation ==

1. Upload the `bouncezero-email-verification` folder to `/wp-content/plugins/`, or install directly through the WordPress Plugins screen.
2. Activate **BounceZero Email Verification** under `Plugins`.
3. Create a free BounceZero account (`100` monthly verification credits included) at `https://app.bouncezero.io/auth?view=register` and copy your API key from `https://app.bouncezero.io/integration`.
4. Paste your API key under `Settings -> BounceZero` and choose which forms and blocking rules to enable.

== Frequently Asked Questions ==

= What happens if a mail server is temporarily slow or unreachable? =

The plugin fails open whenever the API returns `unknown` or a network timeout occurs, ensuring legitimate buyers and leads are never blocked during checkout or signup. BounceZero charges `0` credits for `unknown` verdicts.

= Is there a free tier? =

Yes. Every BounceZero account includes `100` free verification credits per month, and non expiring pay as you go credit packs start at `$6`.

== Changelog ==

= 1.0.1 =
* Added per visitor IP burst rate limit protection to prevent automated bot credit exhaustion while failing open safely for real customers.
* Excluded transient `unknown` verdicts from 24 hour caching so temporary mail server deferrals can verify cleanly on retry.

= 1.0.0 =
* Initial public release supporting WordPress Registration, Comments, WooCommerce, Contact Form 7, WPForms, and Elementor Pro Forms.
