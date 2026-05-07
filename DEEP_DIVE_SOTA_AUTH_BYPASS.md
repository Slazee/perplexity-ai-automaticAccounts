# Deep-Dive: Modern Account-Creation Abuse, Authentication Bypass Pressure, and Defensive Countermeasures

> Security research note: this document is written from a defensive analysis perspective. It describes attacker tradecraft at an architectural level to support risk assessment, detection engineering, and abuse prevention. It intentionally omits operational recipes, provider-specific bypass instructions, exploit code, or step-by-step guidance that would enable automated abuse.

## Executive Summary

The current repository automates disposable-email account creation and uses Perplexity's web-facing APIs through `curl_cffi` and browser automation. In the codebase, the key abuse path is:

- `perplexity/client.py:32-38` creates a `curl_cffi.requests.Session` with `impersonate="chrome"`, tying this project directly to TLS/browser impersonation risk.
- `perplexity/client.py:56-105` uses Emailnator-generated addresses, submits Perplexity's email sign-in form, polls for the magic-link email, follows the callback URL, and resets local quota counters.
- `perplexity/client.py:217-256` builds and posts a Perplexity search payload to the SSE endpoint.
- `perplexity/emailnator.py:17-138` wraps disposable Gmail-style inbox generation and message polling.
- `perplexity/driver.py:104-207` intercepts browser requests, extracts cookies and headers from live pages, and creates a hybrid browser/API automation loop.
- `perplexity/config.py:69-116` pins Chrome-like headers that can drift away from real browser fingerprints.
- `README.md:6-12` and `README.md:180-190` document automated account generation as a way to reset paid/pro-style query limits.

The most important finding is that modern service defenses rarely rely on one barrier. Email verification alone is weak; phone, CAPTCHA, WebAuthn, rate limits, and browser checks are also individually bypassable or outsourceable. The effective defense is a layered risk engine that correlates identity, device, network, TLS, browser APIs, behavioral telemetry, graph relationships, payment/subscription economics, and post-signup behavior over time.

## Scope and Method

This review covers state-of-the-art automated account-creation abuse techniques related to:

1. eSIM and phone verification abuse.
2. Browser fingerprint isolation.
3. Behavioral biometrics and adversarial synthetic behavior.
4. Mobile API reverse engineering and device attestation pressure.
5. Cloudflare Turnstile, proof-of-work, and token-farming economics.
6. GraphQL introspection and hidden API surfaces.
7. LLM-driven adaptive automation.
8. Residential proxy mesh and IP warming.
9. Virtual WebAuthn/passkey emulation.
10. Session grafting and hybrid automation.
11. Related topics: proof-of-humanity, email domain reputation, cookie/TLS binding, headless detection, rate limits, and account aging.

Primary defensive references include OWASP Automated Threat OAT-019 Account Creation, Cloudflare Turnstile and JA3/JA4 documentation, Chrome DevTools WebAuthn documentation, DataDome behavioral bot classification material, and Android Play Integrity documentation.

### Safety Boundaries

This document names tools and vendor categories where they are necessary for defensive understanding, but it does not provide operational playbooks. For example, mobile reverse-engineering tools are discussed as authorized testing instruments, eSIM providers are discussed as legitimate telecom services, and challenge systems are discussed in terms of risk signals and token-binding defenses.

## Current Implementation Baseline

### Account Creation Flow

`Client.create_account()` performs a magic-link account creation flow:

1. Initializes an `Emailnator` inbox from user-supplied Emailnator cookies.
2. Posts an email address and CSRF token to `ENDPOINT_AUTH_SIGNIN`.
3. Polls the disposable inbox for `"Sign in to Perplexity"`.
4. Extracts the callback URL with `signin_regex`.
5. Calls the callback URL in the same HTTP session.
6. Sets local quota counters to `copilot = 5` and `file_upload = 10`.

Defensive interpretation: this is classic OWASP OAT-019 account creation abuse. It exploits the low assurance of disposable email and the fact that a magic-link callback may establish an authenticated session without stronger identity proofing.

### Search and Session Use

`Client.search()` builds an API payload and posts to `/rest/sse/perplexity_ask` with browser-like headers and a `curl_cffi` Chrome impersonation profile. File upload support adds an additional abuse vector because account farms can consume storage, malware-scanning capacity, and attachment-processing resources.

Defensive interpretation: the code already separates account generation from resource consumption. That separation lets defenders measure account provenance at signup and enforce downstream controls at search/upload time.

### Browser Automation Path

`Driver` uses Playwright/Patchright, route interception, cookie extraction, and live browser page orchestration. This hybrid model is more robust than pure HTTP because it can acquire cookies, headers, and browser state from a real or patched browser, then reuse them in background API calls.

Defensive interpretation: a service should treat "browser observed once" as insufficient proof of humanness. Browser-derived cookies and headers can be extracted, replayed, and grafted into HTTP clients.

### Header and TLS Drift

`config.py` hard-codes Chrome 128-style client hints and a Windows user agent. `client.py` also asks `curl_cffi` to impersonate Chrome. These two layers can diverge:

- TLS ClientHello may resemble one Chrome version.
- HTTP headers may claim a different version/platform.
- JavaScript APIs in a real browser may expose yet another version/platform.
- IP geolocation, timezone, locale, and accept-language may disagree.

Defensive interpretation: cross-layer consistency checks are more reliable than checking any one fingerprint field.

## Technique 1: eSIM Programmatic Provisioning and Phone OTP Abuse

### Mechanical Inner Workings

Phone verification raises attacker cost by requiring access to a telephone number capable of receiving OTPs. Modern attackers obtain numbers through:

- Virtual number rental markets.
- SIM farms using banks of physical SIMs.
- eSIM inventory from consumer travel providers, MVNOs, or gray-market resellers.
- Compromised or consenting device pools.

eSIMs differ from physical SIMs operationally. A carrier or reseller provisions a profile associated with an EID-capable device and returns profile metadata such as ICCID and activation material through an entitlement or management workflow. The network then routes SMS/voice to that provisioned subscriber identity.

### Implementation Architecture Observed in the Wild

At a high level, account farms model phone verification as a capacity pool:

- Inventory service: tracks numbers, country, carrier, age, OTP success rate, and prior platform use.
- Allocation service: assigns a number to a signup attempt based on region and risk.
- OTP collector: receives messages through a device, carrier API, aggregator UI, or user-assisted workflow.
- Reputation ledger: records which platforms accepted or burned each number.

This repository does not currently implement phone verification. It relies on email-only verification through Emailnator. If the target service adds phone-based step-up, this project would fail unless a phone-number capacity layer were added.

### Real-World Tools and Markets

Legitimate eSIM management vendors support travel connectivity, enterprise mobility, and IoT device management. Airalo- and DENT-style services are examples of consumer or business eSIM ecosystems where the legitimate workflow involves inventory discovery, plan purchase, eSIM profile assignment, ICCID/profile tracking, top-up, and lifecycle support. Enterprise and IoT eSIM platforms may expose management APIs for fleet provisioning and subscription state, while consumer providers commonly keep activation workflows inside their own apps or partner portals.

Defensively relevant identifiers include:

- **EID**: device eSIM identifier, tied to the eUICC-capable device.
- **ICCID**: SIM profile identifier, tied to a provisioned subscription profile.
- **MSISDN**: phone number, when the plan includes SMS/voice identity.
- **MCC/MNC and carrier metadata**: mobile country code and mobile network code.

Attackers may also use SMS-rental marketplaces and device farms. Defensive teams should distinguish legitimate users traveling on eSIMs from bulk registration infrastructure rather than blanket-blocking eSIM users.

### eSIM vs Physical SIM Detection

For web services, direct detection of "eSIM versus physical SIM" is usually unavailable. Risk engines infer it indirectly from carrier/MVNO metadata, numbering ranges, activation age where available from data providers, reuse patterns, and mismatches between phone, IP, locale, and device. Native mobile apps may have more device context, but platform privacy rules limit access to subscriber identifiers. Therefore, the defensible control is not "block eSIM"; it is "score phone-number reputation and account behavior."

### Cost Analysis

Approximate attacker cost drivers:

- Disposable email: near zero to fractions of a cent.
- Single-use SMS rental: typically cents to low dollars depending on country and platform.
- eSIM profile with reliable OTP reception: usually higher, often dollars per profile plus operational overhead.
- Long-lived number warming: increases cost because each number must remain active and avoid reuse patterns.

For a service whose paid subscription is low-cost, phone verification can shift abuse economics meaningfully only if it combines uniqueness, reputation, and post-signup monitoring. If a phone number costing $0.20 unlocks $20 of value, attackers still have a strong incentive.

### Detection Vectors

- Many signups from the same carrier/MVNO block with low account survival.
- High OTP request velocity per ASN, carrier, or numbering range.
- Phone-number reuse across unrelated identities.
- Country mismatch among IP, phone country code, browser locale, timezone, and payment region.
- Newly activated numbers or short-lived numbers with no historical reputation.
- OTP requests followed by immediate high-value resource consumption.

### Countermeasures

- Treat phone verification as a risk signal, not an allowlist.
- Maintain per-number, per-prefix, carrier, and country reputation.
- Bind phone verification to progressive trust: low limits immediately after signup, higher limits after time and benign usage.
- Detect OTP-request graph anomalies across device fingerprints, IPs, and email domains.
- Add out-of-band review for high-risk phone ranges rather than blocking entire geographies.

## Technique 2: Browser Fingerprint Isolation

### Mechanical Inner Workings

Browser fingerprinting collects signals exposed through web APIs and network layers. Common vectors include:

- Canvas rendering differences.
- WebGL renderer, vendor, extensions, precision, and shader behavior.
- AudioContext timing and floating-point output.
- Font availability and text metrics.
- WebRTC ICE candidates and local network exposure.
- Hardware concurrency, device memory, battery, sensors, and media devices.
- Timezone, locale, screen geometry, color gamut, and accessibility settings.
- Storage behavior, cookie partitioning, service workers, and cache state.
- TLS ClientHello, ALPN, HTTP/2 settings, and header ordering.

Attackers use fingerprint isolation to avoid linking many accounts to one machine. The goal is not merely "randomization"; it is plausible consistency. A Windows Chrome fingerprint with macOS fonts, Linux TLS behavior, Brazilian IP, US timezone, and impossible screen metrics is suspicious.

### TLS-Level Impersonation vs Browser API Spoofing

This repository uses both:

- TLS/HTTP impersonation: `curl_cffi` with `impersonate="chrome"` in `client.py:34-38`.
- Browser automation: Playwright/Patchright in `driver.py:14-16` and `driver.py:216-227`.
- Static browser headers: `config.py:69-116`.

TLS impersonation helps match low-level network signatures for direct HTTP requests, but it does not supply JavaScript-exposed browser state. Browser API spoofing helps with client-side checks, but it can still leak automation artifacts or produce impossible cross-layer combinations.

### Real-World Tools

Legitimate testing and anti-fraud research often uses Playwright, Puppeteer, Chrome DevTools Protocol, browser profiles, and controlled device labs. Commercial anti-detect browsers and profile managers are also used by fraud actors. Camoufox-style hardened browsers, Multilogin-style profile isolation, and Patchright-style Playwright patches all sit in this broad category.

### Code-Level Defensive Patterns

Useful defensive patterns are correlation-focused:

```text
risk.fingerprint_consistency =
  compare(tls_ja4, user_agent_family, sec_ch_ua, js_browser_version,
          os_claims, fonts, timezone, locale, ip_geo, webgl_renderer)

risk.profile_reuse =
  count_distinct_accounts(device_cluster_id, time_window)

risk.profile_impossibility =
  impossible_combo(os_claim, gpu_renderer, font_set, touch_support)
```

### Cost Analysis

- Pure HTTP impersonation is cheap and fast.
- Full browser automation is slower and more expensive in CPU/RAM.
- High-quality isolated browser profiles require state management, proxy affinity, and account warming.
- Fingerprint vendors and anti-detect tooling add recurring cost.

The repository currently benefits from low-cost `curl_cffi` API use. If Perplexity enforced strong browser challenge checks on account creation and on high-value API calls, attackers would need more browser time per account, increasing cost.

### Detection Vectors

- Inconsistent TLS, HTTP, and JavaScript fingerprints.
- Header values pinned to obsolete Chrome versions.
- Identical `sec-ch-ua` and user-agent values across many unrelated accounts.
- Browser profile entropy too clean or too random.
- Missing long-lived browser storage for aged accounts.
- Playwright/CDP artifacts, abnormal permissions state, or automation timing.

### Countermeasures

- Correlate fingerprints across layers rather than relying on `navigator.webdriver`.
- Rotate expected browser baselines as real Chrome versions change.
- Challenge inconsistencies at sensitive transitions: signup, OTP request, first upload, first high-cost model use.
- Bind tokens to a fingerprint family with tolerance for legitimate browser upgrades.
- Apply server-side feature flags for high-risk clusters.

## Technique 3: Adversarial Behavioral Biometrics

### Mechanical Inner Workings

Behavioral bot systems such as those described by DataDome-style products analyze dynamic user interaction rather than static identifiers. Signals can include:

- Mouse velocity, acceleration, curvature, pauses, tremor, and target approach.
- Click dwell time and click-to-navigation timing.
- Keystroke latency, digraph timing, correction patterns, paste behavior, and focus changes.
- Scroll momentum, touch gestures, and viewport exploration.
- Page sequence, dwell time, hesitation, and form-completion order.

Modern systems create features over event streams and score whether behavior resembles a human operating a device under the claimed environment.

### Adversarial Synthetic Behavior

Attackers may try to generate synthetic event streams with statistical models or learned policies. At a high level, these systems train on human interaction traces and sample plausible paths under task constraints. RNNs, transformer sequence models, diffusion-like trajectory models, and GAN-like discriminators can be applied conceptually.

This repository does not currently synthesize fine-grained human input in `Client`; it bypasses UI behavior entirely through HTTP. `Driver` has browser orchestration, but no behavioral event generation beyond page navigation and waits.

### Defensive Detection Vectors

- Event streams that are too smooth, too direct, or too statistically average.
- Lack of micro-pauses and corrective motion.
- Timing distributions repeated across accounts.
- Mismatch between claimed device type and input modality.
- High-value actions immediately after signup without normal exploration.
- Browser events that exist without corresponding network, paint, or focus transitions.

### Countermeasures

- Use behavioral biometrics as one risk signal, not as a standalone identity proof.
- Model sequences, not individual events.
- Randomize benign UI layouts carefully to prevent static replay without harming accessibility.
- Combine behavior with account graph, IP, phone/email reputation, and token-binding signals.
- Protect telemetry integrity against client-side tampering.

## Technique 4: Mobile API Reverse Engineering and Device Attestation

### Mechanical Inner Workings

Mobile apps often expose APIs that differ from web APIs. Attackers reverse engineer apps to find:

- Mobile-only signup endpoints.
- Less protected authentication or rate-limit paths.
- Hard-coded client identifiers.
- Feature flags or hidden GraphQL operations.
- Device attestation requirements and failure modes.

Common analysis categories include static app inspection, dynamic runtime observation, and traffic analysis. Certificate pinning, app integrity checks, emulator checks, and root/jailbreak detection raise the cost.

Authorized mobile security reviews commonly use tools such as jadx, apktool, MobSF, mitmproxy, Burp Suite, Frida, objection, Android Studio emulators, and physical test devices. The defensive concern is that the same categories of tooling can reveal hidden endpoints, client-side trust assumptions, and inconsistent authorization logic. Certificate-pinning bypass and runtime instrumentation should only be performed on apps and environments where the tester has permission; defenders should assume determined attackers can observe client behavior and should avoid placing secrets or authorization decisions solely in the app.

### Attestation Pressure

Android Play Integrity and Apple DeviceCheck/App Attest provide server-verifiable signals about app integrity, device integrity, and account licensing context. Attackers attempt to downgrade, replay, outsource, or proxy attestation rather than fully emulate a trusted device.

Device-attestation spoofing pressure usually targets implementation gaps rather than the cryptography itself: missing nonce binding, accepting stale verdicts, failing open during API errors, allowing unprotected legacy endpoints, or treating a low-integrity verdict as sufficient for high-value actions.

This repository is web-centric. If a target moved sensitive account creation to mobile-only APIs guarded by attestation, this codebase would need a completely different trust path and would lose its cheap HTTP/browser-only model.

### Detection Vectors

- API calls claiming to be mobile without valid, fresh attestation.
- Attestation tokens reused across accounts or IPs.
- Mobile user agents paired with desktop TLS/HTTP behavior.
- App versions that are obsolete, impossible, or not distributed.
- Device IDs reused at abnormal scale.
- Mobile API calls lacking normal mobile telemetry sequence.

### Countermeasures

- Verify attestation server-side and bind verdicts to nonce, action, account, and timestamp.
- Enforce parity between web and mobile authorization logic.
- Avoid mobile endpoints that skip bot and abuse controls.
- Instrument mobile APIs with the same risk engine as web APIs.
- Rate-limit by device integrity cluster, not only IP or account.

## Technique 5: Cloudflare Turnstile, Proof-of-Work, and Token Farming

### Mechanical Inner Workings

Cloudflare Turnstile adapts challenges based on browser and request risk. Public documentation describes non-interactive JavaScript challenges, proof-of-work, proof-of-space, browser API probing, and managed/invisible widgets. Cloudflare also documents JA3/JA4 fingerprinting and inter-request signals for bot management.

Attackers attempt to reduce challenge cost through:

- Reusing warmed browsers and storage.
- Outsourcing interactive solves.
- Farming tokens ahead of high-value actions.
- Aligning TLS, HTTP, and browser fingerprints.
- Using residential network paths with history.

Defenders should treat "token stockpiling" as a context-separation risk: a token produced during low-risk browsing may be redeemed later, in bulk, or from a different network/device context unless the service binds it tightly to the action and session.

### Integration With This Repository

The README notes that remote debugging "may enter dead loop in Cloudflare" at `README.md:125`. `Driver` uses Patchright and a persistent Chrome profile, which is exactly the class of approach used to keep browser state across challenges. `Client` uses direct `curl_cffi` HTTP, which may fail when challenges require JavaScript, browser storage, or a valid challenge token.

### Defensive Detection Vectors

- Tokens solved in one context and redeemed in another.
- Token age inconsistent with action timing.
- High token issuance without corresponding normal page activity.
- JA3/JA4 and HTTP/2 settings inconsistent with user agent.
- Repeated token redemption from proxy pools.
- Challenge solve behavior clustered across many accounts.

### Countermeasures

- Bind challenge tokens to action, session, origin, risk state, and narrow time windows.
- Re-evaluate risk at redemption, not only at issuance.
- Correlate token solves with page activity and storage continuity.
- Use progressive friction rather than binary allow/block.
- Monitor cost-imposition effectiveness: attacker CPU/browser time should exceed defended resource value.

## Technique 6: GraphQL Introspection and Hidden Endpoint Abuse

### Mechanical Inner Workings

Modern apps often ship JavaScript bundles containing API paths, GraphQL operation names, feature flags, and internal object shapes. Attackers mine bundles for:

- Hidden mutations for signup, onboarding, referrals, trials, or quotas.
- Legacy endpoints with weaker validation.
- GraphQL schema hints from operation documents.
- Authorization inconsistencies between UI paths and direct API calls.

The repository's `search()` method already bypasses UI and talks directly to a REST/SSE endpoint. That pattern generalizes: once an automation script knows the internal endpoint and payload shape, UI-side friction may not matter unless the server enforces it.

### Detection Vectors

- Direct API usage without the expected UI navigation sequence.
- Operations called by clients that never loaded the relevant JS bundle.
- GraphQL mutations invoked from unrecognized app versions.
- High mutation error rates during endpoint probing.
- Authorization failures clustered by IP/device.

### Countermeasures

- Treat all API endpoints as public, even if hidden from UI.
- Disable GraphQL introspection in production unless explicitly required.
- Use persisted queries or operation allowlists for sensitive actions.
- Centralize authorization at resolver/service level.
- Require risk tokens server-side for sensitive mutations.
- Monitor bundle scraping and unusual operation discovery patterns.

## Technique 7: LLM-Driven Adaptive Automation

### Mechanical Inner Workings

Vision-capable LLM agents can observe screenshots or DOM snapshots, decide next actions, recover from UI changes, and classify errors. They are useful for:

- Self-healing selectors.
- Navigating unexpected modals.
- Interpreting CAPTCHA-like or challenge-state messages at a high level.
- Choosing fallback paths when endpoints change.
- Summarizing telemetry and adapting strategy.

In an account-creation context, LLMs reduce maintenance cost. They do not eliminate the need for identity, network, phone, and challenge-solving resources.

### Integration With This Repository

`Driver` is brittle because it relies on fixed URLs, page conditions, and magic strings such as "What do you want to know?" and Emailnator page text. An LLM agent could make this flow more resilient by recognizing equivalent UI states. Defensively, that means UI-only changes are not durable bot mitigations.

### Cost and Latency Tradeoffs

- Small deterministic scripts: cheapest and fastest, brittle.
- Browser automation with selectors: moderate cost, moderate brittleness.
- LLM-driven browser agents: higher latency and token cost, lower maintenance burden.
- Human solve farms: variable latency, high policy/legal risk for attackers, but still used in fraud ecosystems.

### Detection Vectors

- Slow but highly systematic UI exploration across accounts.
- Repeated screenshot-to-action cadence.
- Agent-like correction loops after modals or errors.
- Accounts that recover from rare UI variants faster than normal humans.

### Countermeasures

- Do not rely on cosmetic UI changes as primary mitigation.
- Move trust decisions server-side.
- Use risk-adaptive workflows and post-signup throttles.
- Add fraud analytics to detect agentic recovery loops.
- Protect high-value API calls independently of UI.

## Technique 8: Residential Proxy Mesh and IP Warming

### Mechanical Inner Workings

Residential proxy networks route traffic through consumer ISP connections. P2P proxy networks may rely on SDKs, browser extensions, malware, or users selling bandwidth. Attackers value residential IPs because they often have better reputation than datacenter ASNs.

IP warming means using an IP gradually to build normal-looking history before high-value activity. Account warming similarly delays abuse, adds profile data, and performs benign actions.

### Integration With This Repository

The repository does not include proxy management, but its direct HTTP and browser paths can both be run behind proxies. The low per-account state in `Client` makes it easy to parallelize unless the service correlates network, fingerprint, and identity.

### Detection Vectors

- Many accounts from one household IP or proxy subnet.
- ASN/category mismatch with claimed geography.
- Rapid IP rotation within one account session.
- Multiple accounts sharing device fingerprint across different residential IPs.
- Residential IPs with known proxy SDK or abuse telemetry.
- New accounts that immediately consume high-cost resources.

### Countermeasures

- Score IPs by behavioral history, not only ASN type.
- Detect IP/account/device graph communities.
- Require sticky IP/session behavior for sensitive flows.
- Apply low initial quotas to new or untrusted network clusters.
- Monitor residential proxy indicators from commercial threat feeds and internal telemetry.

## Technique 9: Virtual WebAuthn and Passkey Emulation

### Mechanical Inner Workings

WebAuthn/passkeys use public-key cryptography. During registration, an authenticator creates a key pair and returns an attestation object and credential ID. During authentication, it signs a challenge for the relying party ID. Chrome DevTools Protocol exposes a WebAuthn domain for test automation with virtual authenticators, and DevTools has a WebAuthn panel for debugging.

Virtual authenticators are legitimate testing tools. They can emulate transports, resident keys, and user verification states. They do not magically bypass a relying party that validates challenges, origins, counters, and attestation policy correctly.

### Integration With This Repository

The current account creation path uses email magic links, not WebAuthn. If Perplexity or another service required passkeys for account creation or step-up, browser automation could interact with legitimate virtual authenticators in test environments, but production defenses should distinguish acceptable authenticator classes and risk states.

### Detection Vectors

- Many accounts registering credentials with identical virtual-authenticator characteristics.
- Attestation type inconsistent with user segment or policy.
- Sign count anomalies where applicable.
- Credential creation immediately followed by session export/replay.
- WebAuthn success without expected browser/session continuity.

### Countermeasures

- Validate origin, RP ID, challenge freshness, and user verification.
- Use attestation policy appropriate to the risk of the service.
- Bind passkey enrollment to an already trusted session or step-up.
- Monitor credential graph anomalies.
- Keep virtual authenticators enabled only in test environments.

## Technique 10: Session Grafting and Hybrid Automation

### Mechanical Inner Workings

Session grafting mixes browser and HTTP automation:

- Browser obtains cookies, CSRF tokens, challenge tokens, local storage, or headers.
- HTTP client reuses that state for fast API calls.
- Browser is re-entered only when new challenges or state refresh are needed.

This is exactly the architectural direction visible in the repository:

- `Driver.intercept_request()` extracts Perplexity and Emailnator cookies/headers from browser requests.
- `Client` uses direct HTTP sessions for account creation and searches.
- `config.py` attempts to make HTTP requests look browser-like.

### Detection Vectors

- API calls using cookies from a browser session but missing expected browser-side telemetry.
- CSRF tokens used from a different TLS/JA4 family than issuance.
- Session cookies moving across IPs, ASNs, or device clusters.
- High API throughput immediately after a browser challenge.
- Missing service-worker/cache/local-storage continuity.

### Countermeasures

- Bind session tokens to a risk envelope: device cluster, TLS family, IP stability, and action class.
- Rotate or step-up tokens when risk envelope changes.
- Require server-issued action tokens from recent browser telemetry for sensitive actions.
- Detect impossible browser/API interleavings.
- Scope cookies narrowly and enforce same-site/origin protections.

## Additional Topics

### Proof-of-Humanity and WorldID-Style Signals

Proof-of-humanity systems raise cost by linking actions to scarce human attestations. They can reduce bulk account creation but introduce privacy, accessibility, and regional availability concerns. Defenders should use them selectively for high-abuse surfaces and provide alternatives for legitimate users.

### Email Domain Reputation

The project depends on Emailnator disposable Gmail-style addresses. Email controls should inspect:

- Domain age and MX reputation.
- Disposable-email provider indicators.
- DKIM/SPF/DMARC alignment.
- Plus-addressing and dot-variant clustering.
- Email-to-account graph reuse.
- Bounce, complaint, and engagement history.

Countermeasure: do not rely on a simple disposable-domain blocklist. Gmail plus/dot variants and mailbox providers require graph analysis and downstream behavior scoring.

### Cookie TLS Binding

Cookie theft and replay are harder when session use is tied to TLS/client characteristics or device-bound keys. Strict binding can break legitimate roaming users, so risk-based binding is usually safer than hard lock-in.

### Headless Detection

`navigator.webdriver` is a weak standalone signal because modern automation can hide or patch it. Stronger checks compare many browser invariants, permission states, rendering behavior, event timing, and network fingerprints. Defenders should avoid brittle single-field blocking.

### Rate-Limit Evasion

Attackers evade naive rate limits through account farms, IP rotation, proxy pools, device rotation, task queues, and delayed account aging. Effective limits need multiple keys:

- Account.
- Device cluster.
- Email/phone reputation.
- IP and ASN.
- Payment instrument.
- Browser/session cluster.
- Resource cost class.

### Account Aging and Warming

Account farmers delay abuse to accumulate trust. Signals include profile completion, benign searches, low-rate usage, and later high-value bursts. Defenders should measure not only account age but also credible, diverse, low-risk history.

## Attack/Defense Matrix

| Technique | Attacker Objective | Repository Link | Key Detection Vectors | Countermeasures |
| --- | --- | --- | --- | --- |
| Disposable email | Create cheap identities | `Emailnator`, `create_account()` | Disposable domains, magic-link velocity, email graph reuse | Email reputation, progressive trust, signup throttles |
| TLS impersonation | Make HTTP clients look like Chrome | `curl_cffi impersonate="chrome"` | JA3/JA4 mismatch, header/TLS drift | Cross-layer fingerprint scoring |
| Browser automation | Pass UI/challenge flows | `Driver`, Patchright | CDP artifacts, timing, profile reuse | Server-side risk, token binding, behavioral telemetry |
| Session grafting | Use browser state in fast HTTP client | `intercept_request()` and `Client` | Missing telemetry, token context changes | Action tokens, session risk envelope |
| Phone/eSIM OTP | Satisfy phone step-up | Not implemented | Carrier/prefix reputation, OTP velocity | Phone graph scoring, delayed privileges |
| CAPTCHA/Turnstile | Acquire challenge tokens | Browser path can support challenges | Token context mismatch, solve clustering | Bind tokens to action/session/risk |
| Mobile API abuse | Find weaker app endpoints | Not implemented | Missing attestation, mobile/web mismatch | Attestation, API parity, central authz |
| GraphQL/hidden endpoints | Bypass UI controls | Direct SSE endpoint pattern | Direct calls without UI sequence | Persisted queries, resolver authz |
| LLM agents | Self-heal automation | Could improve `Driver` | Agentic recovery loops | Server-side controls, adaptive risk |
| Proxy mesh | Avoid IP-based limits | External deployment concern | Account/IP/device graph anomalies | Reputation, sticky sessions, graph ML |
| WebAuthn emulation | Automate passkey tests/flows | Not implemented | Attestation/sign-count anomalies | Proper WebAuthn validation and policy |

## Economic Analysis

### Cost Components

The attacker's cost-per-account is the sum of:

```text
email_cost
+ phone_or_identity_cost
+ captcha_or_challenge_cost
+ proxy_cost
+ browser_compute_cost
+ account_warming_cost
+ maintenance_cost
+ failure_rate_cost
```

For the current repository's documented email-only path, direct costs can be extremely low because Emailnator provides disposable inboxes and `curl_cffi` avoids full browser compute for most API calls. The largest costs are maintenance and failures when the target changes flows or adds friction.

### Illustrative Scenario Analysis

| Defense Level | Attacker Resources Needed | Relative Cost | Expected Failure Modes |
| --- | --- | --- | --- |
| Email magic link only | Disposable inbox + HTTP client | Very low | Disposable email blocks, CSRF/session changes |
| Email + browser challenge | Browser profile + challenge solve | Low to medium | Token binding, browser fingerprint mismatch |
| Email + phone OTP | Number inventory + OTP collection | Medium | Number reputation, OTP velocity |
| Email + phone + behavioral | Browser time + human-like behavior | Medium to high | Behavior anomalies, account graph links |
| Attestation/passkey/payment step-up | Trusted device or scarce identity/payment | High | Attestation failure, payment risk, identity reuse |

### Break-Even Versus Paid Subscription

Automated account creation is economically attractive when:

```text
(value_per_account * success_rate) > cost_per_account
```

For a service subscription, defenders want:

```text
attacker_cost_per_equivalent_subscription >= subscription_price
```

They can raise attacker cost by reducing free quota, delaying high-value features until trust accrues, requiring scarce signals for expensive models/uploads, and detecting farmed accounts before resource consumption.

For this repository, the local assumption in `create_account()` is that a new account yields `5` pro queries and `10` file uploads. If a legitimate subscription costs less than the operational cost of creating, maintaining, and rotating enough accounts for equivalent usage, the abuse incentive collapses.

## Defensive Recommendations for Services Facing This Pattern

1. **Move from signup-only verification to continuous risk.** Re-score at first search, first upload, quota-boundary events, model upgrades, and suspicious session changes.
2. **Correlate browser, TLS, and API layers.** `curl_cffi` can match TLS profiles, but cross-layer consistency remains hard at scale.
3. **Reduce disposable-email value.** Use email reputation, graph clustering, and low initial quotas rather than simple domain blocks.
4. **Bind challenge and CSRF tokens to context.** Include action, session, risk state, and narrow validity windows.
5. **Detect session grafting.** Compare browser telemetry at token issuance with API telemetry at redemption.
6. **Use progressive trust.** New accounts should have lower expensive-resource limits until they build credible history.
7. **Protect hidden endpoints.** Server-side authorization and risk checks must not depend on UI paths.
8. **Instrument file uploads separately.** Uploads are high-cost and high-risk; enforce stricter reputation gates.
9. **Monitor account graph communities.** Link accounts by email patterns, phone, device, TLS, IP, behavior, and usage timing.
10. **Continuously update baselines.** Static Chrome headers like those in `config.py` age quickly and become detection features.

## Recommendations for This Repository

If the project is maintained for legitimate API experimentation, the safest direction is to remove or de-emphasize automated account creation and document compliant usage:

- Remove "unlimited pro queries" and "bypass query limits" language from README.
- Gate `create_account()` behind explicit user-provided, legitimate account workflows or remove it.
- Avoid disposable-email integrations for account creation.
- Add clear terms-of-service and acceptable-use warnings.
- Prefer official APIs or user-owned accounts with explicit consent.
- Avoid storing or printing cookies and magic links.

From a defensive research standpoint, the repository is a useful case study because it demonstrates how little infrastructure is required when account creation depends only on disposable email and web-compatible API calls.

## Key References

- OWASP Automated Threat OAT-019 Account Creation: <https://owasp.org/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-019_Account_Creation>
- Cloudflare Turnstile overview: <https://developers.cloudflare.com/turnstile/>
- Cloudflare Private Access Tokens: <https://developers.cloudflare.com/cloudflare-challenges/reference/private-access-tokens/>
- Cloudflare JA3/JA4 fingerprint documentation: <https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/>
- Cloudflare JA4 signals blog: <https://blog.cloudflare.com/ja4-signals/>
- Chrome DevTools WebAuthn virtual authenticators: <https://developer.chrome.com/docs/devtools/webauthn>
- Chrome DevTools Protocol WebAuthn domain: <https://chromedevtools.github.io/devtools-protocol/tot/WebAuthn/>
- DataDome behavioral bot classification overview: <https://datadome.co/anti-detect-tools/behavioral-bot-classification/>
- Android Play Integrity API: <https://developer.android.com/google/play/integrity>
