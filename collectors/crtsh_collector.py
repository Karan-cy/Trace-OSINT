import requests
import socket
import time


def normalize_domain(raw: str) -> str:
    """Strips protocol, www., ports, paths, and whitespace."""
    d = raw.strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.split("/")[0].split("?")[0].split(":")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def _fallback_hosts(domain: str) -> list[str]:
    """Resolves root domain and www.<domain> when crt.sh is unavailable."""
    candidates = [domain, f"www.{domain}"]
    resolved = []
    for host in candidates:
        try:
            socket.gethostbyname(host)
            resolved.append(host)
        except socket.gaierror:
            continue
    return resolved or [domain]


def get_subdomains_crtsh(domain: str) -> list[str]:
    """
    Queries crt.sh with retries and exponential backoff.
    Falls back to root/www hosts if crt.sh times out or returns 0 records.
    """
    domain = normalize_domain(domain)
    print(f"[*] Querying crt.sh for subdomains of {domain}...", flush=True)
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}

    subdomains = set()
    max_retries = 2

    for attempt in range(max_retries + 1):
        try:
            response = requests.get(url, headers=headers, timeout=45)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry.get("name_value", "")
                    if name:
                        for cn in name.split("\n"):
                            cn = cn.strip().lower()
                            if cn and not cn.startswith("*."):
                                subdomains.add(cn)
                if subdomains:
                    print(f"[+] Found {len(subdomains)} unique subdomains from crt.sh", flush=True)
                    return sorted(subdomains)
                print(f"[-] crt.sh returned 0 records for {domain}", flush=True)
                break
            else:
                print(f"[-] crt.sh returned HTTP {response.status_code} (attempt {attempt + 1})", flush=True)
        except requests.exceptions.RequestException as e:
            print(f"[-] crt.sh attempt {attempt + 1} failed: {e}", flush=True)

        if attempt < max_retries:
            backoff = 2 ** (attempt + 1)
            time.sleep(backoff)

    fallback = _fallback_hosts(domain)
    print(f"[*] Using DNS fallback targets for {domain}: {fallback}", flush=True)
    return fallback