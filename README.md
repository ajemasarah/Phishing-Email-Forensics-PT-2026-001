# Phishing Triage Case Study: Fake Microsoft "Unusual Sign-in" Email (PT-2026-001)

## Case Overview

| Field | Detail |
| :--- | :--- |
| Case ID | PT-2026-001 |
| Type | Static email analysis and threat-intelligence triage (lab case study on a real-world sample) |
| Scenario | Lab exercise. No real reporter, users, SLA or approver. Blocking, mailbox purge and approval are recommendations, not executed actions. |
| Source | `phishing_pot` public dataset, `email/sample-2.eml`, copied to `01-evidence/sample.eml` on Fri Dec 18 12:11:39 UTC 2026 |
| SHA-256 | `4fbf4c3d80aba156c59004c12c83ff53dd64c9cf7b7a6029e98fe1da0760783a` (25,597 bytes) |
| Subject | `Microsoft account unusual signin activity` |
| Original send date | Fri, 8 Sep 2023 05:47:04 +0000 (Date header) |
| Triage started | Fri Dec 18 14:17:26 UTC 2026 |
| Handling | Isolated Kali VM. No links clicked, nothing detonated. |
| **Verdict** | **Malicious (phishing / social engineering, impersonating Microsoft)** |
| **Severity** | **Medium** (provisional High at intake, downgraded after body analysis: no credential-harvest link or payload found) |
| Confidence | High that it is phishing. Medium on the attacker's end goal (reply-based list validation or scam conversation; later credential theft is possible but not confirmed). |
| ATT&CK (analyst mapping) | T1656 Impersonation; T1598 Phishing for Information |

### Severity rule

| Level | Criteria |
| :--- | :--- |
| High | Impersonates a trusted brand AND tries to steal credentials or deliver malware (fake login link, malicious attachment) |
| Medium | Suspicious or unsolicited, with a risky link or request, but no confirmed credential theft or payload |
| Low | Spam or marketing with no malicious link, attachment or credential request |

![Case intake and severity rule](screenshots/07-case-intake.png)

---

## Findings & Evidence

### 1. Evidence Preservation & Integrity
The raw sample was copied into `01-evidence/`, hashed with SHA-256, locked read-only (`chmod 444`) and timestamped in UTC. The hash was saved to `sample.eml.sha256`.

![Evidence hashing and permissions](screenshots/01-evidence-hash.png)

---

### 2. Email Header & Authentication Analysis

* **Display name vs sender domain:** display name "Microsoft account team", sender `no-reply[@]access-accsecurity[.]com`. This is an attacker-controlled lookalike domain, not a Microsoft domain.
* **Reply-To:** `sotrecognizd[@]gmail[.]com` (free webmail, so replies bypass the claimed sender)
* **Return-Path:** `bounce[@]thcultarfdes[.]co[.]uk` (a third, unrelated domain)
* **Message-ID:** empty
* **Received chain:** the hops visible in the captured headers are Microsoft Exchange Online Protection hops (`outlook.com`, `protection.outlook.com`). The external IP `89[.]144[.]44[.]2` appears in the authentication results as the sender IP.

Authentication results (recorded by Exchange Online Protection):

| Check | Result | Meaning |
| :--- | :--- | :--- |
| SPF | `none` (smtp.mailfrom `thcultarfdes[.]co[.]uk`, sender IP `89[.]144[.]44[.]2`) | The domain publishes no SPF policy, so the sender could not be validated. This is not a pass, and not an explicit fail. |
| DKIM | `none` (message not signed) | No signature to verify |
| DMARC | `permerror`, `action=none` (header.from `access-accsecurity[.]com`) | The policy evaluation errored, and no enforcement action was applied |

![Email headers and authentication results](screenshots/02-email-headers.png)

![Full authentication results and Received chain](screenshots/02b-auth-results-received.png)

---

### 3. Domain & DNS Enrichment (WHOIS / DIG, checked 22 Dec 2026 UTC)

| Domain | Registry WHOIS | DNS |
| :--- | :--- | :--- |
| `access-accsecurity[.]com` | Verisign: "No match" (database update 21:44:24Z) | `NXDOMAIN` (22:02 UTC); `_dmarc` subdomain also `NXDOMAIN` (22:09 UTC) |
| `thcultarfdes[.]co[.]uk` | Nominet: "This domain name has not been registered" (22:09:13 UTC) | `NXDOMAIN` |
| `thebandalisty[.]com` | Not yet checked | Not yet checked |

Neither sender domain is registered today, so no creation date or registrar is available. It cannot be determined whether they expired, were deleted or were taken down since the 2023 send date. This is consistent with throwaway infrastructure. Blocking dead domains stops little now, so retro-hunting and keeping the indicators matter more.

![WHOIS and DIG NXDOMAIN lookups](screenshots/03-whois-dig-domains.png)

![Return-Path domain WHOIS and DMARC lookup](screenshots/03b-whois-uk-dmarc.png)

---

### 4. Sender IP Reputation (checked 22 Dec 2026 UTC)

* **IP:** `89[.]144[.]44[.]2`, hostname `r2[.]mscode[.]pl`
* **ISP / ASN:** MSCode.pl, `AS201132`
* **Usage type / location:** Data center, web hosting, transit. Warsaw, Poland.
* **AbuseIPDB:** confidence score 0%, 1 report from 1 reporter, dated 2026-09-06 (honeypot port scan; categories DDoS attack, port scan)
* **Interpretation:** that report is unrelated to phishing and was filed three years after this email was sent. A 0% score today does not clear a shared hosting IP and does not show what it did in 2023. The verdict does not rely on IP reputation.

![AbuseIPDB lookup for 89.144.44.2](screenshots/04-abuseipdb-lookup.png)

<!-- TODO: add VirusTotal IP result and screenshot -->

---

### 5. MIME Parsing & URL Extraction

Python's `email` library showed one body part (`text/html`) and **no attachment** (no part has a filename). A URL regex found a single `http` URL, a tracking pixel:

* `hxxp://thebandalisty[.]com/track/o43062rdzGz18708448Gdrw1821750fYo33632dSjh176`

The regex does not match `mailto:` links, so those were found by reviewing the `href` and `src` attributes of the HTML (section 6).

![Python MIME parsing and URL extraction](screenshots/05-python-url-extraction.png)

---

### 6. HTML Lure & Evasion Techniques

* **Social engineering lure:** fake alert of a sign-in from `Russia/Moscow` (`103[.]225[.]77[.]255`) on Windows 10 / Firefox, with a "Report The User" button and an opt-out link, to create urgency.
* **Fabricated details:** the "sign-in" time (05:46:57) is seven seconds before the email's own Date header (05:47:04), so it is just the send time. The IP in the body is lure content, not infrastructure. The text contains errors ("sign.in", a comma splice) and the recipient is the dataset placeholder `phishing@pot`.
* **No credential-harvest link:** all three `href` links (lines 10, 38 and 45 of the extracted HTML) are `mailto:` links to `sotrecognizd[@]gmail[.]com` with the same address in cc: two "Report The User" variants and one "Unsubscribe me". Clicking opens a reply to the attacker, which confirms the address is live and starts a conversation.
* **Tracking pixel:** a 1x1 `<img>` with `style="visibility:hidden"` loads from `thebandalisty[.]com`, telling the sender when the email is opened.
* **Filter evasion noise:** random words (e.g. `nergie b326`, `tweeting pbt85voo_pm`) placed inside a `<style>` block (line 57), so they are never shown to the reader but are read by spam filters.
* **Not hidden text:** the `color: #fff` match is the white label on the blue button.

![HTML lure and tracking pixel inspection](screenshots/06-html-lure-analysis.png)

![Visible message text](screenshots/06b-visible-body-text.png)

![Links, tracking pixel and hidden-text check](screenshots/06c-href-src-hidden-check.png)

---

### 7. Why Medium, not High

The email impersonates a trusted brand, but under the severity rule High needs an attempt to steal credentials or deliver malware. No login link and no attachment were found, and the landing page of the tracking URL could not be verified. Credential theft may follow in a later stage of the scam, but that is not confirmed.

---

## Defanged Indicators of Compromise (IOCs)

Machine-readable copy: `03-report/iocs.csv` (10 indicators, SHA-256 `81e208ff3e3300516f764993bbaf61bcafe2743fb09a93c58cbe157a34bdc842`).

| Type | Indicator | Context | Confidence | Action |
| :--- | :--- | :--- | :--- | :--- |
| Email | `no-reply[@]access-accsecurity[.]com` | From address | High | Block sender |
| Email | `bounce[@]thcultarfdes[.]co[.]uk` | Return-Path | High | Block sender |
| Email | `sotrecognizd[@]gmail[.]com` | Reply-To and all `mailto:` links | High | Block, search mail logs, report to Google abuse |
| Domain | `access-accsecurity[.]com` | From domain, lookalike, unregistered at check time | High | Block, retro-hunt |
| Domain | `thcultarfdes[.]co[.]uk` | Return-Path domain, unregistered at check time | High | Block, retro-hunt |
| Domain | `thebandalisty[.]com` | Hosts the tracking pixel | High | Block at proxy/DNS, retro-hunt |
| URL | `hxxp://thebandalisty[.]com/track/o43062rdzGz18708448Gdrw1821750fYo33632dSjh176` | Hidden 1x1 tracking pixel | High | Block, search proxy logs |
| IPv4 | `89[.]144[.]44[.]2` | Sending IP (shared hosting, AbuseIPDB 0% today) | Medium | Flag and monitor, no hard block |
| SHA-256 | `4fbf4c3d80aba156c59004c12c83ff53dd64c9cf7b7a6029e98fe1da0760783a` | Original `sample.eml` | High | Evidence register |
| Subject | `Microsoft account unusual signin activity` | Subject line | Medium | Gateway detection rule |

Informational only, **do not block**: `103[.]225[.]77[.]255` is the IP quoted in the lure text. It is fabricated content, not attacker infrastructure.

![IOC file contents and hash](screenshots/08-iocs-csv.png)

---

## Recommended Defensive Actions (simulated)

1. **Mail gateway:** block the sender and Reply-To addresses above. Add a rule for a "Microsoft" display name sent from a non-Microsoft domain, and flag messages with `spf=none` plus a webmail Reply-To.
2. **Proxy/DNS:** block `thebandalisty[.]com` and the tracking URL. Flag hidden 1x1 images.
3. **Retro-hunt:** search mail and proxy logs from 2023-09-08 onward for the indicators. A request to the tracking URL means the email was opened.
4. **Mailbox purge:** search all mailboxes for the sender, subject and tracking URL and remove matches (described, not executed).
5. **Report** the Gmail address to Google abuse.
6. **Authentication policy:** quarantine or flag unauthenticated mail claiming to be a Microsoft security notice. This message shows `action=none` and no enforcement.
7. **User awareness:** Microsoft security alerts never ask users to reply by email or to "report the user" through a `mailto:` link.
8. **Approval:** simulated (lab exercise, no real approver).

---

## Lessons Learned

* The first severity rating (High) assumed a credential-harvest link before the body was read. The HTML showed only `mailto:` links and a tracking pixel, so the rating was downgraded to Medium. Rate provisionally, then confirm from the evidence.
* A regex for `http(s)` links missed the `mailto:` links. Review `href` and `src` attributes as well as URLs.
* Both sender domains were already unregistered, so WHOIS gave no domain age. Keeping the indicators and retro-hunting matters more than blocking dead domains.

---

## Limitations & Open Items

* One sample, analysed statically. The sample dates from 8 Sep 2023 and all lookups were made on 22 Dec 2026, so DNS, WHOIS and IP reputation reflect today, not 2023.
* No attachment was present. The landing page behind the tracking URL could not be examined.
* Not yet done: VirusTotal check of the sender IP, WHOIS/DNS/URLScan/VirusTotal checks for `thebandalisty[.]com`, and review of the Exchange spam-verdict headers (`X-Forefront-Antispam-Report`, SCL) to see how the message was filed.
* Case status: open until the closure time is recorded in the case note.
* All indicators are **defanged** (`[.]`, `[@]`, `hxxp://`) for safe viewing.

---

## Screenshot Index

All images live in `screenshots/` next to this file. Each was captured with the Kali screenshot tool and shows a UTC timestamp. Kali names files with local time (UTC+3), so filenames run three hours ahead of the UTC times in the report.

| File | Shows |
| :--- | :--- |
| `01-evidence-hash.png` | `cp`, `sha256sum`, `chmod 444`, `date -u`, `ls -l` |
| `02-email-headers.png` | From, Reply-To, Return-Path, Subject, Date, Message-ID and the SPF line |
| `02b-auth-results-received.png` | Full Authentication-Results (SPF, DKIM, DMARC) and the Received hops |
| `03-whois-dig-domains.png` | Verisign "No match" and `NXDOMAIN` for `access-accsecurity[.]com` |
| `03b-whois-uk-dmarc.png` | Nominet "not registered", `NXDOMAIN` for `thcultarfdes[.]co[.]uk` and the `_dmarc` lookup |
| `04-abuseipdb-lookup.png` | AbuseIPDB result for `89[.]144[.]44[.]2` (account name cropped out) |
| `05-python-url-extraction.png` | MIME parts, no attachment, the single URL found |
| `06-html-lure-analysis.png` | Tracking pixel line and the junk text inside the `<style>` block |
| `06b-visible-body-text.png` | The message text the victim sees |
| `06c-href-src-hidden-check.png` | The `href`/`src` list and the hidden-text check |
| `07-case-intake.png` | Case note intake block, updated severity and severity rule |
| `08-iocs-csv.png` | `iocs.csv` contents, line count and SHA-256 |

Pending: VirusTotal IP result (`04b-virustotal-ip.png`) and the checks for `thebandalisty[.]com`.
