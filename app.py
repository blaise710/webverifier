import hashlib
import ipaddress
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import dns.reversename
import requests
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

SECURITY_HEADERS = [
    ("Content-Security-Policy", "high"),
    ("Strict-Transport-Security", "high"),
    ("X-Content-Type-Options", "medium"),
    ("X-Frame-Options", "medium"),
    ("Referrer-Policy", "low"),
    ("Permissions-Policy", "low"),
    ("Cross-Origin-Opener-Policy", "low"),
    ("Cross-Origin-Resource-Policy", "low"),
]

COMMON_PORTS = [80, 443, 21, 22, 25, 3306, 8080, 8443]
PORT_NAMES = {
    80: "HTTP", 443: "HTTPS", 21: "FTP", 22: "SSH",
    25: "SMTP", 3306: "MySQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def normalize_url(raw_url: str) -> str:
    raw = (raw_url or "").strip()
    if not raw:
        raise ValueError("Veuillez saisir une URL.")
    return raw if raw.startswith(("http://", "https://")) else "https://" + raw


def get_resolver() -> dns.resolver.Resolver:
    try:
        r = dns.resolver.Resolver()
        if not list(getattr(r, "nameservers", []) or []):
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = ["8.8.8.8", "1.1.1.1"]
    except Exception:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ["8.8.8.8", "1.1.1.1"]
    r.timeout = 2.0
    r.lifetime = 3.0
    return r


def check_ports(host: str) -> tuple[list[int], list[dict]]:
    open_ports, details = [], []
    for port in COMMON_PORTS:
        try:
            with socket.create_connection((host, port), timeout=0.8) as sock:
                sock.settimeout(0.6)
                banner = ""
                if port in (21, 22, 25):
                    try:
                        banner = sock.recv(128).decode("utf-8", errors="ignore").strip()
                    except Exception:
                        pass
                open_ports.append(port)
                details.append({"port": port, "service": PORT_NAMES.get(port, "TCP"), "banner": banner[:80] or None})
        except Exception:
            pass
    return open_ports, details


def resolve_all_ips(host: str, resolver: dns.resolver.Resolver) -> dict:
    ipv4_list, ipv6_list = [], []
    try:
        for ans in resolver.resolve(host, "A"):
            val = ans.to_text().strip()
            if val not in ipv4_list:
                ipv4_list.append(val)
    except Exception:
        pass
    try:
        for ans in resolver.resolve(host, "AAAA"):
            val = ans.to_text().strip()
            if val not in ipv6_list:
                ipv6_list.append(val)
    except Exception:
        pass
    if not ipv4_list and not ipv6_list:
        try:
            for info in socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
                addr = info[4][0]
                if ":" in addr and addr not in ipv6_list:
                    ipv6_list.append(addr)
                elif ":" not in addr and addr not in ipv4_list:
                    ipv4_list.append(addr)
        except Exception:
            pass

    primary_ip = ipv4_list[0] if ipv4_list else (ipv6_list[0] if ipv6_list else None)
    ptr_records = []
    if primary_ip:
        try:
            rev_name = dns.reversename.from_address(primary_ip)
            for ans in resolver.resolve(rev_name, "PTR"):
                val = ans.to_text().rstrip(".")
                if val and val not in ptr_records:
                    ptr_records.append(val)
        except Exception:
            try:
                rev_host, _, _ = socket.gethostbyaddr(primary_ip)
                if rev_host and rev_host not in ptr_records:
                    ptr_records.append(rev_host)
            except Exception:
                pass

    is_private = False
    if primary_ip:
        try:
            ip_obj = ipaddress.ip_address(primary_ip)
            is_private = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
        except ValueError:
            pass

    return {
        "primary_ip": primary_ip, "ipv4": ipv4_list, "ipv6": ipv6_list,
        "ptr": ptr_records, "is_private": is_private,
    }


def check_dns(host: str) -> dict:
    resolver = get_resolver()
    ip_data = resolve_all_ips(host, resolver)
    records = {"A": ip_data["ipv4"], "AAAA": ip_data["ipv6"], "CNAME": [], "NS": [], "MX": [], "SOA": [], "TXT": [], "CAA": []}
    for rtype in ("CNAME", "NS", "MX", "SOA", "TXT", "CAA"):
        try:
            records[rtype] = [r.to_text().strip('"') for r in resolver.resolve(host, rtype)]
        except Exception:
            records[rtype] = []

    ns_details = []
    for ns in records["NS"][:5]:
        ns_host = ns.rstrip(".")
        ns_ips = []
        try:
            ns_ips = [rec.to_text().strip() for rec in resolver.resolve(ns_host, "A")]
        except Exception:
            pass
        ns_details.append({"host": ns_host, "ips": ns_ips})

    mx_details = []
    for mx in records["MX"]:
        parts = mx.split(None, 1)
        if len(parts) == 2:
            mx_details.append({"priority": int(parts[0]) if parts[0].isdigit() else parts[0], "host": parts[1].rstrip(".")})
        else:
            mx_details.append({"priority": None, "host": mx.rstrip(".")})

    soa_info = None
    if records["SOA"]:
        sp = records["SOA"][0].split()
        if len(sp) >= 7:
            soa_info = {"mname": sp[0].rstrip("."), "rname": sp[1].rstrip("."), "serial": sp[2], "refresh": sp[3], "retry": sp[4], "expire": sp[5], "minimum": sp[6]}

    spf = [t for t in records["TXT"] if t.lower().startswith("v=spf1")]
    dmarc, bimi, dnssec_records = [], [], []
    for sub, target_list in [(f"_dmarc.{host}", dmarc), (f"default._bimi.{host}", bimi)]:
        try:
            target_list.extend([r.to_text().strip('"') for r in resolver.resolve(sub, "TXT")])
        except Exception:
            pass
    for sec_type in ("DNSKEY", "DS"):
        try:
            if resolver.resolve(host, sec_type):
                dnssec_records.append(sec_type)
        except Exception:
            pass

    caa_cas = []
    for c in records["CAA"]:
        parts = c.split()
        if len(parts) >= 3 and parts[1] in ("issue", "issuewild"):
            val = parts[2].strip('"').split(";")[0].strip()
            if val and val != ";":
                caa_cas.append(val)

    return {
        "ip_resolution": ip_data, "records": records, "ns_details": ns_details,
        "mx_details": mx_details, "soa": soa_info, "spf": spf, "dmarc": dmarc,
        "bimi": bimi, "dnssec": {"enabled": len(dnssec_records) > 0, "records_found": dnssec_records},
        "caa_cas": sorted(set(caa_cas)),
    }


def check_ip_and_asn(ip: str | None, is_private: bool = False) -> dict:
    if not ip:
        return {"available": False, "reason": "Aucune IP résolue"}
    if is_private:
        return {"available": True, "ip": ip, "scope": "Privée / Locale", "asn": "N/A (IP privée)", "as_name": "Réseau local / privé", "org": "Réseau privé", "isp": "Local", "city": None, "region": None, "country": None, "timezone": None}
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,timezone,isp,org,as,asname,query", timeout=3)
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                as_raw = data.get("as") or ""
                asn_num = as_raw.split()[0] if as_raw.startswith("AS") else (as_raw or None)
                return {"available": True, "ip": data.get("query") or ip, "scope": "Publique", "asn": asn_num, "as_raw": as_raw or None, "as_name": data.get("asname") or None, "org": data.get("org") or None, "isp": data.get("isp") or None, "city": data.get("city") or None, "region": data.get("regionName") or None, "country": data.get("country") or None, "timezone": data.get("timezone") or None}
    except Exception:
        pass
    return {"available": True, "ip": ip, "scope": "Publique", "asn": None, "as_name": None, "org": None, "isp": None, "city": None, "region": None, "country": None, "timezone": None}


def detect_cdn_and_provider(headers_lower: dict, asn_info: dict, ns_list: list[str]) -> list[str]:
    detected = []
    ns_joined = " ".join(ns_list).lower()
    as_joined = f"{asn_info.get('org') or ''} {asn_info.get('isp') or ''} {asn_info.get('as_name') or ''}".lower()
    server_val = headers_lower.get("server", "").lower()

    providers = [
        ("Cloudflare", "cf-ray" in headers_lower or "cloudflare" in server_val or "cloudflare" in as_joined or "cloudflare" in ns_joined),
        ("Vercel", "x-vercel-id" in headers_lower or "vercel" in server_val or "vercel" in as_joined),
        ("Amazon Web Services (AWS)", "x-amz-cf-id" in headers_lower or "amazons3" in server_val or "amazon" in as_joined),
        ("Fastly", ("x-served-by" in headers_lower and "cache-" in headers_lower.get("x-served-by", "").lower()) or "fastly" in as_joined),
        ("GitHub Pages", "x-github-request-id" in headers_lower or "github.com" in server_val),
        ("Netlify", "x-nf-request-id" in headers_lower or "netlify" in server_val),
        ("Nginx", "nginx" in server_val),
        ("Apache", "apache" in server_val),
    ]
    for name, cond in providers:
        if cond and name not in detected:
            detected.append(name)
    return detected


def check_tls_cert(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                handshake_ms = round((time.perf_counter() - t0) * 1000)
                cert = ssock.getpeercert() or {}
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                alpn = ssock.selected_alpn_protocol()

                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                days_left = None
                lifespan_days = None
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                    if not_before:
                        start_dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        lifespan_days = (exp_dt - start_dt).days

                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                san = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                fingerprint = (
                    ":".join(f"{b:02X}" for b in hashlib.sha256(der_cert).digest()[:12])
                    if der_cert
                    else None
                )

                return {
                    "reachable": True, "handshake_ms": handshake_ms, "tls_version": tls_version,
                    "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
                    "alpn": alpn or "N/A",
                    "issuer_cn": issuer.get("commonName") or issuer.get("organizationName"),
                    "subject_cn": subject.get("commonName"),
                    "valid_from": not_before, "valid_to": not_after,
                    "days_left": days_left, "lifespan_days": lifespan_days,
                    "serial": cert.get("serialNumber"), "fingerprint": fingerprint, "san": san[:15],
                }
    except Exception as exc:
        return {"reachable": False, "error": str(exc)}




def check_robots_and_sitemap(base_url: str) -> dict:
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    headers = {"User-Agent": "WebVerifier-Audit/1.0"}

    robots_info = {"found": False, "url": root + "/robots.txt", "disallows": [], "sitemap_declared": None}
    try:
        r = requests.get(root + "/robots.txt", timeout=3, headers=headers)
        if r.status_code == 200 and r.text:
            disallows = []
            sitemap_url = None
            for line in r.text.splitlines()[:250]:
                clean = line.split("#", 1)[0].strip()
                low = clean.lower()
                if low.startswith("disallow:"):
                    path_val = clean.split(":", 1)[1].strip()
                    if path_val and path_val not in disallows:
                        disallows.append(path_val)
                elif low.startswith("sitemap:") and not sitemap_url:
                    sitemap_url = clean.split(":", 1)[1].strip()
            robots_info = {
                "found": True,
                "url": root + "/robots.txt",
                "disallows": disallows[:10],
                "disallow_count": len(disallows),
                "sitemap_declared": sitemap_url,
            }
    except Exception:
        pass

    sitemap_target = robots_info.get("sitemap_declared") or (root + "/sitemap.xml")
    sitemap_info = {"found": False, "url": sitemap_target}
    try:
        sm = requests.get(sitemap_target, timeout=3, headers=headers)
        if sm.status_code == 200 and ("<urlset" in sm.text.lower() or "<sitemapindex" in sm.text.lower() or "<?xml" in sm.text.lower()):
            sitemap_info = {"found": True, "url": sitemap_target}
    except Exception:
        pass

    return {"robots": robots_info, "sitemap": sitemap_info}


def check_security_txt(base_url: str) -> dict:
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = requests.get(root + path, timeout=3, headers={"User-Agent": "WebVerifier-Audit/1.0"})
            if r.status_code == 200 and ("contact:" in r.text.lower() or "expires:" in r.text.lower()):
                return {"found": True, "url": root + path, "preview": r.text.strip()[:220]}
        except Exception:
            pass
    return {"found": False, "url": None, "preview": None}






def check_cookies(headers_lower: dict, raw_headers=None) -> dict:
    raw_cookies = []
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        raw_cookies = raw_headers.getlist("Set-Cookie")
    if not raw_cookies and "set-cookie" in headers_lower:
        raw_cookies = [headers_lower["set-cookie"]]

    cookies = []
    for line in raw_cookies:
        parts = [part.strip() for part in str(line).split(";") if part.strip()]
        if not parts:
            continue
        name_val = parts[0].split("=", 1)[0].strip()
        attrs_low = [x.lower() for x in parts[1:]]
        has_httponly = any(x == "httponly" for x in attrs_low)
        has_secure = any(x == "secure" for x in attrs_low)
        samesite_val = None
        for x in attrs_low:
            if x.startswith("samesite="):
                samesite_val = x.split("=", 1)[1].strip()
                break

        cookies.append({
            "name": name_val or "cookie",
            "httponly": has_httponly,
            "secure": has_secure,
            "samesite": samesite_val,
        })

    return {
        "count": len(cookies),
        "items": cookies[:15],
    }


def check_stack_and_trackers(headers_lower: dict, html_text: str) -> dict:
    body = (html_text or "")[:250000]
    body_low = body.lower()
    server = headers_lower.get("server", "").lower()
    powered = headers_lower.get("x-powered-by", "").lower()

    stack_rules = [
        ("WordPress", "wp-content/" in body_low or "wp-includes/" in body_low),
        ("Shopify", "cdn.shopify.com" in body_low or "shopify-checkout" in body_low or "x-shopid" in headers_lower),
        ("Wix", "wixstatic.com" in body_low or "x-wix-" in " ".join(headers_lower.keys())),
        ("Drupal", "drupal.settings" in body_low or "/sites/default/files" in body_low or "x-drupal-cache" in headers_lower),
        ("Next.js", "__next_data__" in body_low or "/_next/static/" in body_low or "x-nextjs-cache" in headers_lower),
        ("Nuxt", "__nuxt__" in body_low or "/_nuxt/" in body_low),
        ("React", "data-reactroot" in body_low or "react-dom" in body_low),
        ("Vue.js", "data-v-" in body_low or "vue.runtime" in body_low or "vue.global" in body_low),
        ("PHP", "php" in powered or ".php" in body_low),
        ("Nginx", "nginx" in server),
        ("Apache", "apache" in server),
        ("Express / Node.js", "express" in powered),
    ]

    tracker_rules = [
        ("Google Tag Manager", "googletagmanager.com/gtm.js" in body_low or "gtm.js" in body_low),
        ("Google Analytics", "google-analytics.com/analytics.js" in body_low or "googletagmanager.com/gtag/js" in body_low or "gtag(" in body_low),
        ("Meta Pixel", "connect.facebook.net" in body_low or "fbq(" in body_low),
        ("Microsoft Clarity", "clarity.ms/tag/" in body_low),
        ("Hotjar", "static.hotjar.com" in body_low or "hj(" in body_low),
        ("Matomo", "matomo.js" in body_low or "piwik.js" in body_low),
        ("TikTok Pixel", "analytics.tiktok.com" in body_low or "ttq.load" in body_low),
        ("LinkedIn Insight", "snap.licdn.com" in body_low),
    ]

    stack = [name for name, cond in stack_rules if cond]
    trackers = [name for name, cond in tracker_rules if cond]
    return {"stack": stack, "trackers": trackers}


def audit_target(raw_url: str) -> dict:
    started_at = time.perf_counter()
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        raise ValueError("URL ou nom d'hôte invalide.")

    advisories = []
    checks_done = 0

    def add_advisory(level: str, title: str, detail: str):
        advisories.append({"level": level, "title": title, "detail": detail})

    t_dns = time.perf_counter()
    dns_info = check_dns(host)
    dns_ms = round((time.perf_counter() - t_dns) * 1000)
    checks_done += 9

    ip_res = dns_info["ip_resolution"]
    primary_ip = ip_res.get("primary_ip")

    if ip_res.get("ipv4"):
        add_advisory("passed", "Résolution IPv4 (A) réussie", ", ".join(ip_res["ipv4"]))
    else:
        add_advisory("issues", "Aucun enregistrement DNS A", "Impossible de résoudre l'hôte en IPv4.")

    if ip_res.get("ipv6"):
        add_advisory("info", "Support IPv6 (AAAA) détecté", ", ".join(ip_res["ipv6"][:3]))

    if ip_res.get("ptr"):
        add_advisory("info", "Reverse DNS (PTR) trouvé", ", ".join(ip_res["ptr"]))

    if dns_info["spf"]:
        add_advisory("passed", "Enregistrement SPF détecté", dns_info["spf"][0][:140])
    else:
        add_advisory("issues", "Aucun enregistrement SPF trouvé", "Publier un enregistrement TXT v=spf1.")

    if dns_info["dmarc"]:
        add_advisory("passed", "Enregistrement DMARC détecté", dns_info["dmarc"][0][:140])
    else:
        add_advisory("issues", "Aucun enregistrement DMARC trouvé", "Publier un enregistrement TXT _dmarc.")

    if dns_info["dnssec"]["enabled"]:
        add_advisory("passed", "DNSSEC actif", "Enregistrements : " + ", ".join(dns_info["dnssec"]["records_found"]))
    else:
        add_advisory("info", "DNSSEC non détecté", "Aucun enregistrement DNSKEY ou DS trouvé.")

    asn_info = check_ip_and_asn(primary_ip, ip_res.get("is_private", False))
    checks_done += 2
    if asn_info.get("asn"):
        add_advisory(
            "info",
            f"ASN identifié : {asn_info['asn']}",
            f"{asn_info.get('org') or asn_info.get('as_name') or 'Organisation non précisée'}",
        )

    t_tcp = time.perf_counter()
    open_ports, port_details = check_ports(host)
    tcp_ms = round((time.perf_counter() - t_tcp) * 1000)
    checks_done += len(COMMON_PORTS)

    tls_info = check_tls_cert(host, 443)
    checks_done += 4
    if tls_info.get("reachable"):
        ver = tls_info.get("tls_version")
        days = tls_info.get("days_left")
        if ver in ("TLSv1.3", "TLSv1.2"):
            add_advisory("passed", f"Protocole {ver} actif", f"Suite : {tls_info.get('cipher')}")
        else:
            add_advisory("warnings", f"Protocole TLS ancien ({ver})", "Privilégier TLSv1.2 ou TLSv1.3.")

        if days is not None and days < 15:
            add_advisory("issues", "Certificat SSL proche de l'expiration", f"Expire dans {days} jours.")
        elif days is not None:
            add_advisory("passed", "Certificat SSL valide", f"Expire dans {days} jours.")
    else:
        add_advisory("warnings", "Connexion TLS 443 indisponible", tls_info.get("error", "Erreur TLS"))

    http_info = {"ok": False}
    t_http = time.perf_counter()
    try:
        resp = requests.get(
            url, timeout=6, allow_redirects=True,
            headers={"User-Agent": "WebVerifier-Audit/1.0"},
        )
        server_resp_ms = round((time.perf_counter() - t_http) * 1000)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        raw_resp_headers = getattr(getattr(resp, "raw", None), "headers", None)
        cookies_info = check_cookies(headers_lower, raw_resp_headers)
        checks_done += 1
        if cookies_info["count"] > 0:
            weak = [
                c["name"] for c in cookies_info["items"]
                if not c["httponly"] or not c["secure"] or not c["samesite"]
            ]
            if weak:
                add_advisory(
                    "warnings",
                    "Cookies sans attributs complets",
                    f"{len(weak)} cookie(s) à surveiller : " + ", ".join(weak[:5]),
                )
            else:
                add_advisory("passed", "Cookies sécurisés", f"{cookies_info['count']} cookie(s) avec drapeaux complets.")
        html_sample = resp.text[:250000] if "html" in (resp.headers.get("Content-Type") or "").lower() else ""
        stack_info = check_stack_and_trackers(headers_lower, html_sample)
        checks_done += 2
        if stack_info["stack"]:
            add_advisory("info", "Stack détectée", ", ".join(stack_info["stack"]))
        if stack_info["trackers"]:
            add_advisory("warnings" if len(stack_info["trackers"]) >= 3 else "info", "Trackers détectés", ", ".join(stack_info["trackers"]))

        redirect_chain = [
            {"status": h.status_code, "url": h.url, "location": h.headers.get("Location")}
            for h in resp.history
        ]
        redirect_chain.append({"status": resp.status_code, "url": resp.url, "location": None})
        providers = detect_cdn_and_provider(headers_lower, asn_info, dns_info["records"]["NS"])

        missing_headers, present_headers = [], {}
        for h_name, sev in SECURITY_HEADERS:
            checks_done += 1
            val = headers_lower.get(h_name.lower())
            if val:
                present_headers[h_name] = val
                add_advisory("passed", f"En-tête {h_name} présent", val[:140])
            else:
                missing_headers.append(h_name)
                add_advisory("issues" if sev == "high" else "warnings", f"En-tête {h_name} manquant", f"Sévérité : {sev}")

        checks_done += 3
        http_info = {
            "ok": True, "initial_url": url, "final_url": resp.url,
            "final_host": urlparse(resp.url).hostname, "status_code": resp.status_code,
            "reason": resp.reason, "response_ms": server_resp_ms, "dns_ms": dns_ms,
            "tcp_ms": tcp_ms, "tls_ms": tls_info.get("handshake_ms", 0),
            "redirects_count": len(resp.history), "redirect_chain": redirect_chain,
            "server": resp.headers.get("Server", "Non exposé"),
            "powered_by": resp.headers.get("X-Powered-By", "Non exposé"),
            "via": resp.headers.get("Via"), "cache_control": resp.headers.get("Cache-Control"),
            "content_type": resp.headers.get("Content-Type"), "providers": providers,
            "all_headers_count": len(resp.headers), "present_headers": present_headers,
            "missing_headers": missing_headers,
        }
        add_advisory(
            "passed" if resp.status_code < 400 else "warnings",
            f"Réponse HTTP {resp.status_code}",
            f"Serveur : {http_info['server']} • {server_resp_ms} ms",
        )
    except Exception as exc:
        http_info = {"ok": False, "error": str(exc)}
        checks_done += 1
        add_advisory("issues", "Échec de la requête HTTP", str(exc))

    robots_sitemap_info = check_robots_and_sitemap(url)
    checks_done += 2
    r_inf = robots_sitemap_info["robots"]
    s_inf = robots_sitemap_info["sitemap"]
    if r_inf.get("found"):
        d_cnt = r_inf.get("disallow_count", len(r_inf.get("disallows", [])))
        add_advisory("info", "Fichier robots.txt trouvé", f"{d_cnt} chemin(s) Disallow détecté(s).")
    else:
        add_advisory("info", "Fichier robots.txt absent", "Aucun robots.txt accessible.")
    if s_inf.get("found"):
        add_advisory("passed", "Sitemap XML détecté", s_inf.get("url"))
    else:
        add_advisory("info", "Sitemap XML absent", "Aucun sitemap XML détecté.")

    sec_txt = check_security_txt(url)
    checks_done += 1
    add_advisory(
        "passed" if sec_txt["found"] else "info",
        "Fichier security.txt trouvé" if sec_txt["found"] else "Fichier security.txt absent",
        sec_txt["url"] if sec_txt["found"] else "Aucun security.txt détecté.",
    )

    total_checks = max(45, checks_done)
    elapsed_sec = round(time.perf_counter() - started_at, 1)
    summary = {
        "issues": sum(1 for a in advisories if a["level"] == "issues"),
        "warnings": sum(1 for a in advisories if a["level"] == "warnings"),
        "info": sum(1 for a in advisories if a["level"] == "info"),
        "passed": sum(1 for a in advisories if a["level"] == "passed"),
    }

    return {
        "target": url, "host": host, "ip": primary_ip, "ip_resolution": ip_res,
        "asn_info": asn_info, "checks_count": total_checks, "elapsed_sec": elapsed_sec,
        "summary": summary, "advisories": advisories, "geo": asn_info,
        "http": http_info,
        "cookies_info": cookies_info if "cookies_info" in locals() else {"count": 0, "items": []},
        "stack_info": stack_info if "stack_info" in locals() else {"stack": [], "trackers": []}, "dns": dns_info, "ports": open_ports,
        "port_details": port_details, "tls": tls_info, "robots_sitemap": robots_sitemap_info if "robots_sitemap_info" in locals() else {"robots": {"found": False}, "sitemap": {"found": False}},
        "security_txt": sec_txt,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")
    try:
        return jsonify(audit_target(raw_url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Erreur d'analyse : {exc}"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
