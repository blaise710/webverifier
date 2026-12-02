# Web Vérifier

Outil léger d'audit web et de reconnaissance réseau développé avec **Flask** (Python) et une interface sombre réactive (**HTML / CSS / JS**), pensé pour fonctionner en local y compris sur **Termux**.

## Fonctionnalités

* **Réseau, IP & ASN :** résolution IPv4 (`A`), IPv6 (`AAAA`), Reverse DNS (`PTR`), ASN/organisation, géolocalisation IP et détection CDN/infrastructure.
* **DNS & E-mail :** enregistrements `A`, `AAAA`, `CNAME`, `NS`, `MX`, `SOA`, `TXT`, `CAA`, état **DNSSEC**, **SPF**, **DMARC** et **BIMI**.
* **TLS & Certificat SSL :** version TLS, suite chiffrée, ALPN, temps de poignée de main, validité, jours restants, SAN et empreinte.
* **Sécurité HTTP & État serveur :** en-têtes de sécurité (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`), chaîne de redirections et chronométrage.
* **Ports & Services :** sondage TCP ciblé sur les ports courants avec récupération de bannière lorsque disponible.
* **Stack & Trackers :** identification d'indices technologiques (CMS, frameworks, serveurs) et de scripts/trackers courants.
* **Cookies (`Set-Cookie`) :** vérification des drapeaux `HttpOnly`, `Secure` et `SameSite`.
* **Robots.txt, Sitemap & Security.txt :** détection de `/robots.txt` (règles `Disallow`), `/sitemap.xml` et `/.well-known/security.txt`.
* **Ergonomie & Export :** synthèse `Advisory` (Issues, Warnings, Informational, Passed), historique local des URLs récentes, aperçu/copie JSON et téléchargement du rapport JSON.

## Installation et lancement (Termux / Linux)

```bash
git clone [https://github.com/VOTRE-UTILISATEUR/webverifier.git](https://github.com/VOTRE-UTILISATEUR/webverifier.git)
cd webverifier
pip install flask requests dnspython
python app.py
cd ~/webverifier && cat << 'EOF' > README.md
# Web Vérifier

Outil léger d'audit web et de reconnaissance réseau développé avec **Flask** (Python) et une interface sombre réactive (**HTML / CSS / JS**), pensé pour fonctionner en local y compris sur **Termux**.

## Fonctionnalités

* **Réseau, IP & ASN :** résolution IPv4 (`A`), IPv6 (`AAAA`), Reverse DNS (`PTR`), ASN/organisation, géolocalisation IP et détection CDN/infrastructure.
* **DNS & E-mail :** enregistrements `A`, `AAAA`, `CNAME`, `NS`, `MX`, `SOA`, `TXT`, `CAA`, état **DNSSEC**, **SPF**, **DMARC** et **BIMI**.
* **TLS & Certificat SSL :** version TLS, suite chiffrée, ALPN, temps de poignée de main, validité, jours restants, SAN et empreinte.
* **Sécurité HTTP & État serveur :** en-têtes de sécurité (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`), chaîne de redirections et chronométrage.
* **Ports & Services :** sondage TCP ciblé sur les ports courants avec récupération de bannière lorsque disponible.
* **Stack & Trackers :** identification d'indices technologiques (CMS, frameworks, serveurs) et de scripts/trackers courants.
* **Cookies (`Set-Cookie`) :** vérification des drapeaux `HttpOnly`, `Secure` et `SameSite`.
* **Robots.txt, Sitemap & Security.txt :** détection de `/robots.txt` (règles `Disallow`), `/sitemap.xml` et `/.well-known/security.txt`.
* **Ergonomie & Export :** synthèse `Advisory` (Issues, Warnings, Informational, Passed), historique local des URLs récentes, aperçu/copie JSON et téléchargement du rapport JSON.

## Installation et lancement (Termux / Linux)

```bash
git clone [https://github.com/VOTRE-UTILISATEUR/webverifier.git](https://github.com/VOTRE-UTILISATEUR/webverifier.git)
cd ~/webverifier && cat << 'EOF' > README.md
# Web Vérifier

Outil léger d'audit web et de reconnaissance réseau développé avec **Flask** (Python) et une interface sombre réactive (**HTML / CSS / JS**), pensé pour fonctionner en local y compris sur **Termux**.

## Fonctionnalités

* **Réseau, IP & ASN :** résolution IPv4 (`A`), IPv6 (`AAAA`), Reverse DNS (`PTR`), ASN/organisation, géolocalisation IP et détection CDN/infrastructure.
* **DNS & E-mail :** enregistrements `A`, `AAAA`, `CNAME`, `NS`, `MX`, `SOA`, `TXT`, `CAA`, état **DNSSEC**, **SPF**, **DMARC** et **BIMI**.
* **TLS & Certificat SSL :** version TLS, suite chiffrée, ALPN, temps de poignée de main, validité, jours restants, SAN et empreinte.
* **Sécurité HTTP & État serveur :** en-têtes de sécurité (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`), chaîne de redirections et chronométrage.
* **Ports & Services :** sondage TCP ciblé sur les ports courants avec récupération de bannière lorsque disponible.
* **Stack & Trackers :** identification d'indices technologiques (CMS, frameworks, serveurs) et de scripts/trackers courants.
* **Cookies (`Set-Cookie`) :** vérification des drapeaux `HttpOnly`, `Secure` et `SameSite`.
* **Robots.txt, Sitemap & Security.txt :** détection de `/robots.txt` (règles `Disallow`), `/sitemap.xml` et `/.well-known/security.txt`.
* **Ergonomie & Export :** synthèse `Advisory` (Issues, Warnings, Informational, Passed), historique local des URLs récentes, aperçu/copie JSON et téléchargement du rapport JSON.

## Installation et lancement (Termux / Linux)

```bash
git clone [https://github.com/VOTRE-UTILISATEUR/webverifier.git](https://github.com/VOTRE-UTILISATEUR/webverifier.git)
cd webverifier
pip install flask requests dnspython
python app.py
cd ~/webverifier && cat << 'EOF' > README.md
# Web Vérifier

Outil léger d'audit web et de reconnaissance réseau développé avec **Flask** (Python) et une interface sombre réactive (**HTML / CSS / JS**), pensé pour fonctionner en local y compris sur **Termux**.

## Fonctionnalités

* **Réseau, IP & ASN :** résolution IPv4 (`A`), IPv6 (`AAAA`), Reverse DNS (`PTR`), ASN/organisation, géolocalisation IP et détection CDN/infrastructure.
* **DNS & E-mail :** enregistrements `A`, `AAAA`, `CNAME`, `NS`, `MX`, `SOA`, `TXT`, `CAA`, état **DNSSEC**, **SPF**, **DMARC** et **BIMI**.
* **TLS & Certificat SSL :** version TLS, suite chiffrée, ALPN, temps de poignée de main, validité, jours restants, SAN et empreinte.
* **Sécurité HTTP & État serveur :** en-têtes de sécurité (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`), chaîne de redirections et chronométrage.
* **Ports & Services :** sondage TCP ciblé sur les ports courants avec récupération de bannière lorsque disponible.
* **Stack & Trackers :** identification d'indices technologiques (CMS, frameworks, serveurs) et de scripts/trackers courants.
* **Cookies (`Set-Cookie`) :** vérification des drapeaux `HttpOnly`, `Secure` et `SameSite`.
* **Robots.txt, Sitemap & Security.txt :** détection de `/robots.txt` (règles `Disallow`), `/sitemap.xml` et `/.well-known/security.txt`.
* **Ergonomie & Export :** synthèse `Advisory` (Issues, Warnings, Informational, Passed), historique local des URLs récentes, aperçu/copie JSON et téléchargement du rapport JSON.

## Installation et lancement (Termux / Linux)

```bash
git clone [https://github.com/VOTRE-UTILISATEUR/webverifier.git](https://github.com/VOTRE-UTILISATEUR/webverifier.git)
