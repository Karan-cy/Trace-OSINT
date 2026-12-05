import shodan
import socket
import os
import time

def get_shodan_data(domain: str):
    """
    Resolves a domain to an IP and queries Shodan for exposed services.
    """
    # Grab the API key from the environment
    api_key = os.environ.get("SHODAN_API_KEY")
    if not api_key:
        print("[-] SHODAN_API_KEY environment variable not found!")
        return []

    print(f"[*] Querying Shodan for {domain}...")
    
    try:
        # First, we must resolve the domain to an IP address because Shodan searches by IP
        ip = socket.gethostbyname(domain)
        print(f"[*] Resolved {domain} to {ip}")
    except socket.gaierror:
        print(f"[-] Could not resolve IP for {domain}")
        return []

    try:
        # Initialize the Shodan API
        api = shodan.Shodan(api_key)
        
        # Query Shodan for the IP
        # We wrap this in a try/except because Shodan throws an exception if the IP isn't in their database
        host_info = api.host(ip)
        
        services = []
        for item in host_info.get('data', []):
            services.append({
                "port": item.get('port'),
                "protocol": item.get('transport', 'tcp'),
                "banner": item.get('data', '').strip()[:100] # Keep banner short
            })
            
        print(f"[+] Found {len(services)} exposed services for {domain}")
        return services
        
    except shodan.APIError as e:
         # This usually just means Shodan hasn't scanned this IP recently, which is normal.
        print(f"[-] Shodan API Error for {domain}: {e}")
        return []
    except Exception as e:
        print(f"[-] Unexpected error connecting to Shodan: {e}")
        return []

if __name__ == "__main__":
    # We use a test domain known to have exposed ports
    # NOTE: You MUST set your SHODAN_API_KEY in your terminal before running this manually:
    # $env:SHODAN_API_KEY="your_key_here"
    results = get_shodan_data("scanme.nmap.org")
    print(results)