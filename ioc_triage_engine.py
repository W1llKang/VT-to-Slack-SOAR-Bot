import requests
import json
import time 

# Credentials
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE"
SLACK_WEBHOOK_URL = "YOUR_SLACK_WEBHOOK_URL_HERE"

def send_slack_alert(ip, malicious_count):
    message = {
        "text": f"🚨 *CRITICAL SOC ALERT* 🚨\n*Malicious IP Detected:* `{ip}`\n*VirusTotal Score:* {malicious_count} security vendors flagged this as malicious.\n*Action Required:* Immediate firewall block recommended."
    }
    requests.post(SLACK_WEBHOOK_URL, json=message)
    print(f"    [+] Alert successfully dispatched to Slack for {ip}!")

def check_ip_reputation(ip_address):
    print(f"[*] Scanning IP: {ip_address}...")
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
    
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        data = response.json()
        stats = data['data']['attributes']['last_analysis_stats']
        malicious_count = stats['malicious']
        
        if malicious_count > 0:
            print(f"    [!] VERDICT: {malicious_count} vendors flagged {ip_address}. Initiating Slack Alert...")
            # If it is malicious, trigger the Slack function!
            send_slack_alert(ip_address, malicious_count)
        else:
            print(f"    [✓] VERDICT: {ip_address} is clean. Moving on.")
    else:
        print(f"    [!] Error: VirusTotal returned status {response.status_code}")

ip_list = [
    "8.8.8.8", 
    "84.38.130.118", 
    "8.8.4.4"
]

print("=== INITIATING AUTOMATED THREAT HUNT ===")

for ip in ip_list:
    check_ip_reputation(ip)
    print("    [zZz] Pausing for 16 seconds to respect API rate limits...\n")
    time.sleep(16) 

print("=== THREAT HUNT COMPLETE ===")
