import whois
from datetime import datetime

def get_whois_data(domain: str):
    """
    Retrieves WHOIS information for a given domain.
    """
    print(f"[*] Running WHOIS lookup for {domain}...")
    try:
        w = whois.whois(domain)
        
        # WHOIS data can sometimes return lists for dates, we just want the first one
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        expiration_date = w.expiration_date
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]

        return {
            "registrar": w.registrar,
            "creation_date": creation_date.isoformat() if isinstance(creation_date, datetime) else None,
            "expiration_date": expiration_date.isoformat() if isinstance(expiration_date, datetime) else None,
            "emails": w.emails
        }
    except Exception as e:
        print(f"[-] WHOIS lookup failed: {e}")
        return None

# Quick test execution
if __name__ == "__main__":
    result = get_whois_data("example.com")
    print(result)