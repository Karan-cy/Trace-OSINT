import os
import phonenumbers
from phonenumbers import geocoder, carrier, timezone
from phonenumbers.phonenumberutil import number_type, PhoneNumberType
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Request, File, UploadFile, Header
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from secure import Secure
from sqlalchemy.orm import Session
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

import database
import models
from database import get_db
from tasks import run_osint_scan, celery_app
from collectors.crtsh_collector import normalize_domain

load_dotenv()

models.Base.metadata.create_all(bind=database.engine)

limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Trace OSINT")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

secure_headers = Secure()
DASHBOARD_API_KEY = os.environ.get("DASHBOARD_API_KEY", "").strip()
ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/tiff", "image/webp"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

def verify_api_key(x_api_key: str | None = Header(default=None)):
    if DASHBOARD_API_KEY and x_api_key != DASHBOARD_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")

@app.middleware("http")
async def set_secure_headers(request: Request, call_next):
    response = await call_next(request)
    secure_headers.set_headers(response)
    return response

app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
async def read_index():
    return FileResponse("static/index.html")

# --- GPS EXIF HELPER ---
def _dms_to_decimal(dms, ref: str) -> float:
    degrees, minutes, seconds = float(dms[0]), float(dms[1]), float(dms[2])
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if ref in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)

def _extract_gps_coords(exif_data) -> dict | None:
    gps_ifd = exif_data.get_ifd(0x8825)
    if not gps_ifd:
        return None
    gps_parsed = {GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
    lat_dms, lat_ref = gps_parsed.get("GPSLatitude"), gps_parsed.get("GPSLatitudeRef")
    lon_dms, lon_ref = gps_parsed.get("GPSLongitude"), gps_parsed.get("GPSLongitudeRef")
    if lat_dms and lat_ref and lon_dms and lon_ref:
        try:
            lat = _dms_to_decimal(lat_dms, lat_ref)
            lon = _dms_to_decimal(lon_dms, lon_ref)
            return {"latitude": lat, "longitude": lon, "maps_url": f"https://www.google.com/maps?q={lat},{lon}"}
        except Exception:
            return None
    return None

# --- URL ANALYSIS & HISTORY ENDPOINTS ---
@app.post("/api/scan/{domain:path}", dependencies=[Depends(verify_api_key)])
@limiter.limit("5/minute")
async def trigger_scan(request: Request, domain: str):
    clean_domain = normalize_domain(domain)
    if not clean_domain or "." not in clean_domain:
        raise HTTPException(status_code=400, detail="Please enter a valid domain name.")
    task = run_osint_scan.delay(clean_domain)
    return {"status": "accepted", "domain": clean_domain, "task_id": task.id}

@app.get("/api/task/{task_id}")
async def get_task_status(task_id: str):
    task_result = celery_app.AsyncResult(task_id)
    return {"task_id": task_id, "status": task_result.status}

@app.get("/api/domains")
async def list_scanned_domains(db: Session = Depends(get_db)):
    domains = db.query(models.TargetDomain).order_by(models.TargetDomain.id.desc()).limit(15).all()
    return {"domains": [{"domain": d.domain_name, "subdomains_count": len(d.subdomains), "registrar": d.registrar} for d in domains]}

@app.get("/api/results/{domain:path}")
async def get_results(domain: str, db: Session = Depends(get_db)):
    clean_domain = normalize_domain(domain)
    db_domain = db.query(models.TargetDomain).filter(models.TargetDomain.domain_name == clean_domain).first()
    if not db_domain:
        raise HTTPException(status_code=404, detail="Domain not found.")
    
    total_vulnerabilities = 0
    open_ports_summary = {}
    subdomains_list = []
    services_list = []

    for sub in db_domain.subdomains:
        subdomains_list.append(sub.subdomain_name)
        for svc in sub.services:
            total_vulnerabilities += 1
            port_name = str(svc.port)
            open_ports_summary[port_name] = open_ports_summary.get(port_name, 0) + 1
            services_list.append({"host": sub.subdomain_name, "port": svc.port, "protocol": svc.protocol, "banner": (svc.banner or "No banner")[:120]})

    return {
        "domain": db_domain.domain_name,
        "whois": {"registrar": db_domain.registrar or "N/A", "creation_date": db_domain.creation_date or "N/A", "expiration_date": db_domain.expiration_date or "N/A"},
        "open_ports": open_ports_summary, "subdomains": subdomains_list, "services": services_list, "vulnerabilities": total_vulnerabilities,
    }

# --- FORENSIC EXIF VIEWER ---
@app.post("/api/exif", dependencies=[Depends(verify_api_key)])
@limiter.limit("10/minute")
async def extract_exif(request: Request, file: UploadFile = File(...)):
    if file.content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(status_code=400, detail="Upload JPEG, TIFF, or WebP.")
    
    contents = await file.read()
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 10 MB.")
    await file.seek(0)
    
    try:
        image = Image.open(file.file)
        exif_data = image.getexif()
        if not exif_data:
            return {"error": "No EXIF metadata found."}

        clean_exif = {}
        for tag_id, value in exif_data.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if isinstance(value, bytes) or tag == "GPSInfo":
                continue
            clean_exif[tag] = str(value)

        return {"filename": file.filename, "exif": clean_exif, "gps": _extract_gps_coords(exif_data)}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Image processing failed: {str(e)}")

# --- DEEP PHONE LOOKUP ---
@app.post("/api/phone/{number}", dependencies=[Depends(verify_api_key)])
@limiter.limit("15/minute")
async def phone_lookup(request: Request, number: str):
    try:
        cleaned = number.strip()
        if not cleaned.startswith("+"): cleaned = "+" + cleaned
        parsed_num = phonenumbers.parse(cleaned)
        
        if not phonenumbers.is_valid_number(parsed_num):
            return {"error": "Invalid format. Use +[CountryCode][Number]."}

        location = geocoder.description_for_number(parsed_num, "en")
        carrier_name = carrier.name_for_number(parsed_num, "en")
        
        # Forensic Line Type Detection
        ntype = number_type(parsed_num)
        type_map = {
            PhoneNumberType.MOBILE: "Mobile",
            PhoneNumberType.FIXED_LINE: "Landline",
            PhoneNumberType.VOIP: "VoIP / Virtual (Potential Burner)",
            PhoneNumberType.TOLL_FREE: "Toll-Free"
        }
        
        # Timezone Mapping
        tzs = timezone.time_zones_for_number(parsed_num)
        
        return {
            "number": cleaned,
            "location": location or "Unknown",
            "carrier": carrier_name or "Unknown",
            "line_type": type_map.get(ntype, "Other/Unknown"),
            "timezones": ", ".join(tzs) if tzs else "Unknown"
        }
    except Exception as e:
        return {"error": str(e)}