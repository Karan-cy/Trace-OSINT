import os
import time
import requests
from celery import Celery
from celery.schedules import crontab
import database
import models
from collectors.crtsh_collector import get_subdomains_crtsh, normalize_domain
from collectors.shodan_collector import get_shodan_data
from collectors.whois_collector import get_whois_data

redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
celery_app = Celery("tasks", broker=redis_url, backend=redis_url)

# Automated 24-hour scheduled re-scan via Celery Beat
celery_app.conf.beat_schedule = {
    "daily-attack-surface-rescan": {
        "task": "tasks.rescan_all_tracked_domains",
        "schedule": crontab(hour=2, minute=0),  # Runs daily at 02:00 UTC
    },
}
celery_app.conf.timezone = "UTC"

WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "")


def send_alert(message: str):
    print(f"🚨 ALERT: {message}", flush=True)
    if WEBHOOK_URL:
        try:
            requests.post(WEBHOOK_URL, json={"content": f"🚨 **OSINT Alert:** {message}"}, timeout=10)
        except Exception as e:
            print(f"[-] Webhook failed: {e}", flush=True)


@celery_app.task
def rescan_all_tracked_domains():
    """Periodic Celery Beat task that re-scans every tracked domain for delta changes."""
    db = database.SessionLocal()
    try:
        domains = [d.domain_name for d in db.query(models.TargetDomain).all()]
        for domain in domains:
            run_osint_scan.delay(domain)
        return {"queued_domains": len(domains)}
    finally:
        db.close()


@celery_app.task
def run_osint_scan(raw_domain: str):
    domain = normalize_domain(raw_domain)
    print(f"--- [CELERY WORKER] Starting Background Scan for {domain} ---", flush=True)
    send_alert(f"🟢 Initiated scan for target: `{domain}`")

    db = database.SessionLocal()
    try:
        db_domain = db.query(models.TargetDomain).filter(models.TargetDomain.domain_name == domain).first()
        if not db_domain:
            db_domain = models.TargetDomain(domain_name=domain)
            db.add(db_domain)
            db.commit()
            db.refresh(db_domain)
            send_alert(f"🆕 Started tracking new domain: `{domain}`")

        # 1. WHOIS Intelligence (always runs, independent of crt.sh)
        whois_info = get_whois_data(domain)
        if whois_info:
            db_domain.registrar = whois_info.get("registrar") or db_domain.registrar
            db_domain.creation_date = whois_info.get("creation_date") or db_domain.creation_date
            db_domain.expiration_date = whois_info.get("expiration_date") or db_domain.expiration_date
            db.commit()

        # 2. Subdomain Enumeration (with DNS fallback if crt.sh times out)
        subdomains = get_subdomains_crtsh(domain)

        for sub_name in subdomains[:5]:
            db_sub = db.query(models.Subdomain).filter(models.Subdomain.subdomain_name == sub_name).first()
            if not db_sub:
                db_sub = models.Subdomain(subdomain_name=sub_name, domain_id=db_domain.id)
                db.add(db_sub)
                db.commit()
                db.refresh(db_sub)
                send_alert(f"🔍 New Subdomain Discovered: `{sub_name}`")

            # Respect Shodan free-tier rate limit
            time.sleep(1.5)

            services = get_shodan_data(sub_name)
            for svc in services:
                db_svc = db.query(models.ExposedService).filter(
                    models.ExposedService.subdomain_id == db_sub.id,
                    models.ExposedService.port == svc["port"]
                ).first()

                if not db_svc:
                    new_svc = models.ExposedService(
                        subdomain_id=db_sub.id,
                        port=svc["port"],
                        protocol=svc["protocol"],
                        banner=svc["banner"],
                    )
                    db.add(new_svc)
                    send_alert(f"⚠️ VULNERABILITY: New open port `{svc['port']} ({svc['protocol']})` on `{sub_name}`!")
            db.commit()

        send_alert(f"✅ Background scan finished for `{domain}`.")
        return {"status": "completed", "domain": domain, "targets_checked": len(subdomains[:5])}
    finally:
        db.close()