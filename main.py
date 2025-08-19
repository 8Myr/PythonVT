import os
import requests
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")


def format_timestamp(ts):
    if not ts:
        return "Not available"
    return str(ts) 


def ipAddress(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    response = requests.get(url, headers=headers)
    try:
        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        print("\n=== VirusTotal Information ===\n")
        print(f"IP: {attributes.get('ip_address', 'Not available')}")
        print(f"Country: {attributes.get('country', 'Not available')}")
        print(f"Network: {attributes.get('network', 'Not available')}")
        print(f"ASN: {attributes.get('asn', 'Not available')}")
        print(f"Organization: {attributes.get('as_owner', 'Not available')}")
        print(f"Reputation: {attributes.get('reputation', 'Not available')}")
        print(f"Popularity rank: {attributes.get('popularity_rank', {}).get('rank', 'Not available')}")
        print(f"Categories: {', '.join(attributes.get('categories', {}).values()) or 'Not available'}")
        print(f"Tags: {', '.join(attributes.get('tags', [])) or 'Not available'}")
        print(f"Last analysis: {attributes.get('last_analysis_date')}")
        print("\n--- Analysis statistics ---")
        print(f"Malicious: {attributes.get('last_analysis_stats', {}).get('malicious', 'Not available')}")
        print(f"Suspicious: {attributes.get('last_analysis_stats', {}).get('suspicious', 'Not available')}")
        print(f"Harmless: {attributes.get('last_analysis_stats', {}).get('harmless', 'Not available')}")
        print(f"Undetected: {attributes.get('last_analysis_stats', {}).get('undetected', 'Not available')}")
        links = attributes.get('links', {})
        if links:
            print("\n--- Associated links ---")
            for link in links.values():
                print(f"  - {link}")
        print("\n--- WHOIS ---")
        print(attributes.get('whois', 'Not available'))
    except Exception as e:
        print("Error decoding JSON:", e)
        print(response.text)
