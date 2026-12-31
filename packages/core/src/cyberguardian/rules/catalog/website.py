"""Website security checks."""

from __future__ import annotations

from cyberguardian.contracts.checks import CheckRef
from cyberguardian.contracts.enums import Severity
from cyberguardian.rules._build import MDN_HEADERS, OWASP_HEADERS, OWASP_TLS, make

S = Severity

CHECKS: list[CheckRef] = [
    make(
        "web.https.available",
        "website",
        "HTTPS is available",
        "transport",
        S.CRITICAL,
        "The site must be reachable over HTTPS with a certificate chain that the operating-system trust "
        "store accepts. Without valid HTTPS, traffic between visitors and the site can be read or modified.",
        "Provision a TLS certificate (for example with Let's Encrypt / ACME) and serve the site on port 443. "
        "If HTTPS is intentionally unavailable, do not expose the site to untrusted networks.",
        references=[OWASP_TLS, "https://letsencrypt.org/getting-started/"],
        tags=["tls"],
    ),
    make(
        "web.https.redirect",
        "website",
        "HTTP redirects to HTTPS",
        "transport",
        S.HIGH,
        "Plain HTTP requests should be redirected (301/308) to the HTTPS equivalent on the same host so that "
        "visitors never land on an unencrypted page.",
        "Configure the web server to redirect all HTTP (port 80) requests to HTTPS with a 301 or 308 status, "
        "keeping the path and query string.",
        references=[OWASP_TLS, "https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections"],
        tags=["tls", "redirect"],
    ),
    make(
        "web.tls.certificate_valid",
        "website",
        "TLS certificate is valid",
        "transport",
        S.CRITICAL,
        "The certificate must be within its validity period, issued by a trusted CA and match the hostname. "
        "Browsers block expired, untrusted or mismatched certificates.",
        "Renew the certificate before it expires, install the full intermediate chain, and make sure the "
        "certificate covers every hostname the site is served on (Subject Alternative Names).",
        references=[OWASP_TLS],
        tags=["tls", "certificate"],
    ),
    make(
        "web.tls.certificate_expiry",
        "website",
        "TLS certificate expiry window",
        "transport",
        S.HIGH,
        "Certificates expiring within 30 days are a warning; an expired certificate breaks the site.",
        "Enable automatic renewal (ACME) and monitor expiry. Renew now if the certificate expires soon.",
        warning_severity=S.MEDIUM,
        references=[OWASP_TLS],
        tags=["tls", "certificate"],
    ),
    make(
        "web.tls.certificate_key",
        "website",
        "TLS certificate key strength",
        "transport",
        S.MEDIUM,
        "Certificates must use keys of at least 2048 bits for RSA or 256 bits for elliptic curves, and must "
        "not be signed with SHA-1.",
        "Re-issue the certificate with a modern key (RSA ≥ 2048 bits or ECDSA P-256+) and a SHA-256 signature.",
        references=[OWASP_TLS],
        tags=["tls", "certificate"],
    ),
    make(
        "web.tls.protocols",
        "website",
        "TLS protocol versions",
        "transport",
        S.HIGH,
        "TLS 1.0 and 1.1 are deprecated (RFC 8996) and must not be accepted. TLS 1.2 is the minimum; "
        "TLS 1.3 should be offered.",
        "Disable TLS 1.0/1.1 on the server, prefer TLS 1.3 and use a modern cipher list "
        "(see the Mozilla SSL Configuration Generator).",
        warning_severity=S.LOW,
        references=[OWASP_TLS, "https://datatracker.ietf.org/doc/html/rfc8996"],
        tags=["tls"],
    ),
    make(
        "web.tls.chain_order",
        "website",
        "TLS certificate chain is complete",
        "transport",
        S.MEDIUM,
        "The server must send every intermediate certificate so that clients can build a chain to a trusted "
        "root. Incomplete chains cause failures on clients without the intermediate cached.",
        "Configure the server to send the full chain (leaf certificate followed by intermediates).",
        references=[OWASP_TLS],
        extended=True,
        tags=["tls", "certificate"],
    ),
    make(
        "web.headers.hsts",
        "website",
        "HTTP Strict Transport Security (HSTS)",
        "headers",
        S.HIGH,
        "HSTS tells browsers to always use HTTPS for this host, preventing protocol-downgrade and "
        "cookie-stealing attacks.",
        "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` once HTTPS works on all "
        "subdomains. Consider HSTS preloading only after careful validation.",
        warning_severity=S.LOW,
        references=[f"{MDN_HEADERS}/Strict-Transport-Security", OWASP_HEADERS],
        tags=["headers"],
    ),
    make(
        "web.headers.csp",
        "website",
        "Content Security Policy (CSP)",
        "headers",
        S.HIGH,
        "A CSP limits which scripts, styles and resources a browser may execute, which is the main defence "
        "against cross-site scripting (XSS).",
        "Deploy a Content-Security-Policy header, starting in report-only mode. Avoid `unsafe-inline` and "
        "`unsafe-eval`; use nonces or hashes for inline scripts.",
        warning_severity=S.MEDIUM,
        references=[f"{MDN_HEADERS}/Content-Security-Policy", OWASP_HEADERS],
        tags=["headers", "xss"],
    ),
    make(
        "web.headers.x_content_type_options",
        "website",
        "X-Content-Type-Options",
        "headers",
        S.LOW,
        "`X-Content-Type-Options: nosniff` stops browsers from MIME-sniffing responses, which mitigates "
        "content-type confusion attacks.",
        "Add the header `X-Content-Type-Options: nosniff` to all responses.",
        references=[f"{MDN_HEADERS}/X-Content-Type-Options", OWASP_HEADERS],
        tags=["headers"],
    ),
    make(
        "web.headers.referrer_policy",
        "website",
        "Referrer-Policy",
        "headers",
        S.LOW,
        "A restrictive Referrer-Policy limits how much URL information leaks to third parties when visitors "
        "follow links.",
        "Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MDN_HEADERS}/Referrer-Policy", OWASP_HEADERS],
        tags=["headers", "privacy"],
    ),
    make(
        "web.headers.frame_protection",
        "website",
        "Clickjacking protection (frame-ancestors / X-Frame-Options)",
        "headers",
        S.MEDIUM,
        "Without `frame-ancestors` (CSP) or `X-Frame-Options`, the site can be embedded in an iframe and "
        "used for clickjacking.",
        "Send `Content-Security-Policy: frame-ancestors 'none'` (or `X-Frame-Options: DENY`) unless the site "
        "must be embeddable.",
        references=[f"{MDN_HEADERS}/X-Frame-Options", OWASP_HEADERS],
        tags=["headers", "clickjacking"],
    ),
    make(
        "web.headers.permissions_policy",
        "website",
        "Permissions-Policy",
        "headers",
        S.LOW,
        "Permissions-Policy restricts which browser APIs (camera, microphone, geolocation, …) the site may use.",
        "Send a Permissions-Policy header disabling features the site does not use, for example "
        "`camera=(), microphone=(), geolocation=()`.",
        warning_severity=S.INFORMATIONAL,
        references=[f"{MDN_HEADERS}/Permissions-Policy", OWASP_HEADERS],
        tags=["headers"],
    ),
    make(
        "web.headers.cross_origin_policies",
        "website",
        "Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy",
        "headers",
        S.LOW,
        "COOP and CORP isolate the site from other origins, mitigating cross-site leaks and side-channel "
        "attacks such as Spectre.",
        "Send `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` "
        "(or `same-site`) unless cross-origin embedding is required.",
        warning_severity=S.INFORMATIONAL,
        references=[
            f"{MDN_HEADERS}/Cross-Origin-Opener-Policy",
            f"{MDN_HEADERS}/Cross-Origin-Resource-Policy",
        ],
        tags=["headers"],
    ),
    make(
        "web.headers.server_disclosure",
        "website",
        "Server version disclosure",
        "headers",
        S.LOW,
        "`Server` and `X-Powered-By` headers reveal software versions and make targeted attacks easier.",
        "Hide version details, for example `server_tokens off;` in nginx, `ServerTokens Prod` in Apache, or "
        "remove the `X-Powered-By` header.",
        warning_severity=S.INFORMATIONAL,
        references=[OWASP_HEADERS],
        tags=["headers", "information-disclosure"],
    ),
    make(
        "web.cookies.secure_attributes",
        "website",
        "Cookie security attributes",
        "cookies",
        S.MEDIUM,
        "Cookies set over HTTPS should use `Secure`; session cookies should use `HttpOnly`; cookies should "
        "declare a `SameSite` policy.",
        "Set the `Secure`, `HttpOnly` and `SameSite=Lax` (or `Strict`) attributes on session cookies and add "
        "`__Host-`/`__Secure-` prefixes where possible.",
        warning_severity=S.LOW,
        references=[
            "https://owasp.org/www-community/controls/SecureCookieAttribute",
            OWASP_HEADERS,
        ],
        tags=["cookies"],
    ),
    make(
        "web.dns.records",
        "website",
        "DNS records resolve",
        "dns",
        S.HIGH,
        "The hostname must resolve to public IP addresses. A site with no A/AAAA records is unreachable; "
        "a record pointing at a private or reserved address indicates a misconfiguration.",
        "Publish correct A or AAAA records for the hostname and remove records pointing at private or "
        "reserved address space.",
        references=["https://www.cloudflare.com/learning/dns/what-is-dns/"],
        tags=["dns"],
    ),
    make(
        "web.dns.caa",
        "website",
        "DNS CAA records",
        "dns",
        S.LOW,
        "CAA records restrict which certificate authorities may issue certificates for the domain, reducing "
        "the risk of mis-issuance.",
        'Add a CAA record listing the certificate authorities you use, for example `CAA 0 issue "letsencrypt.org"`.',
        warning_severity=S.INFORMATIONAL,
        references=["https://letsencrypt.org/docs/caa/"],
        tags=["dns", "certificate"],
    ),
    make(
        "web.email.spf",
        "website",
        "SPF record",
        "email",
        S.HIGH,
        "An SPF record declares which mail servers may send mail for the domain, helping receivers reject "
        "forged senders.",
        "Publish a single SPF TXT record (`v=spf1 ... -all`) listing your mail providers. Keep it under "
        "10 DNS lookups and end with `-all`.",
        warning_severity=S.LOW,
        references=["https://www.rfc-editor.org/rfc/rfc7208"],
        tags=["email", "phishing"],
    ),
    make(
        "web.email.dmarc",
        "website",
        "DMARC record",
        "email",
        S.HIGH,
        "DMARC tells receivers how to handle mail that fails SPF/DKIM and provides reporting, which is the "
        "main defence against domain spoofing.",
        "Publish a DMARC TXT record at `_dmarc.<domain>`, starting with `p=none` for monitoring and moving to "
        "`p=quarantine` or `p=reject` once legitimate mail sources are aligned.",
        warning_severity=S.LOW,
        references=["https://www.rfc-editor.org/rfc/rfc7489", "https://dmarc.org/overview/"],
        tags=["email", "phishing"],
    ),
    make(
        "web.email.dkim",
        "website",
        "DKIM discovery",
        "email",
        S.MEDIUM,
        "DKIM adds a cryptographic signature to outgoing mail. Discovery probes common selector names; "
        "absence is only a warning because custom selectors cannot be discovered.",
        "Configure DKIM signing with your mail provider and publish the public key at "
        "`<selector>._domainkey.<domain>`.",
        warning_severity=S.LOW,
        references=["https://www.rfc-editor.org/rfc/rfc6376"],
        tags=["email", "phishing"],
    ),
    make(
        "web.disclosure.security_txt",
        "website",
        "security.txt disclosure",
        "disclosure",
        S.LOW,
        "A `/.well-known/security.txt` file tells security researchers how to report vulnerabilities "
        "responsibly (RFC 9116).",
        "Publish `/.well-known/security.txt` over HTTPS with a `Contact:` field and an `Expires:` field in the future.",
        warning_severity=S.INFORMATIONAL,
        references=["https://www.rfc-editor.org/rfc/rfc9116", "https://securitytxt.org/"],
        tags=["disclosure"],
    ),
    make(
        "web.content.mixed_content",
        "website",
        "Mixed-content references on the home page",
        "content",
        S.MEDIUM,
        "Pages served over HTTPS must not reference scripts, styles or images over plain `http://`, which "
        "browsers block or downgrade and which can leak data.",
        "Replace `http://` resource URLs with `https://` or protocol-relative URLs and enable "
        "`Content-Security-Policy: upgrade-insecure-requests`.",
        references=["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"],
        extended=True,
        tags=["content"],
    ),
    make(
        "web.content.exposed_git",
        "website",
        "Exposed Git metadata",
        "content",
        S.HIGH,
        "A web-accessible `/.git/` directory leaks source code, history and possibly credentials. "
        "Only checked for verified domains.",
        "Block access to `/.git/` in the web server configuration and never deploy the repository's "
        "metadata directory to production.",
        references=[
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/"
        ],
        extended=True,
        tags=["content", "information-disclosure"],
    ),
    make(
        "web.headers.consistency",
        "website",
        "Security headers are consistent across pages",
        "headers",
        S.LOW,
        "Security headers should be present on every sampled same-origin page, not only on the home page.",
        "Apply security headers globally (at the server or middleware level) instead of per page.",
        warning_severity=S.INFORMATIONAL,
        references=[OWASP_HEADERS],
        extended=True,
        tags=["headers"],
    ),
    make(
        "web.https.canonical_host",
        "website",
        "Canonical host redirect",
        "transport",
        S.LOW,
        "Pick one canonical hostname (apex or `www`) and redirect the other to it so cookies and HSTS "
        "policy apply consistently.",
        "Configure a permanent redirect from the non-canonical hostname to the canonical one over HTTPS.",
        warning_severity=S.INFORMATIONAL,
        references=[OWASP_TLS],
        extended=True,
        tags=["tls", "redirect"],
    ),
]
