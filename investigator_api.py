import requests # Library to request connection to Internet, have interraction with URLs and APIs
import json

print("---AUTOMATIZATION INVESTIGATOR OF IPs (THREAT INTEL) ---")

# 1.- Put the IP you want to investigate(You can try the IP of a public DNS server)
ip_to_investigate = input("Put the IP you want to investigate. (ex: 8.8.8.8): ")

# URL of the public API
url = f"http://ip-api.com/json/{ip_to_investigate}"

print(f"\n[i] Verification of the database of Inteligence of Threats to: {ip_to_investigate}...")

try:
    # 2.- We get the petition to the API
    response = requests.get(url, timeout = 5)

    # 3.- We transform the response of the server to a dictionary of Python
    data_ip = response.json()

    if data_ip.get("status") == "success":
        print("\n[DETAILS OF THE FOUNDED THREATS]")
        print("-" * 50)
        print(f"Country:       {data_ip.get('country')} ({data_ip.get('countryCode')})")
        print(f"Region/Prov:{data_ip.get('regionName')}")
        print(f"City:     {data_ip.get('city')}")
        print(f"ISP/Provider:{data_ip.get('isp')}")
        print(f"Organization:{data_ip.get('org')}")
        print("-" * 50)

        # 5.- We took an automate decision about the IP by geolocalization of the IP
        # We will simulate a office, if it comes from other part it going to alert us.
        if data_ip.get("countryCode") != "AR":
            print("[CRITICAL ALERT] Access from outside the country.")
            print("                   Suggest: Block range of Geolocalization of the IP.")
        else:
            print("Traffic of the IP is from Argentina. Continue with the audit of the IP.")
    else:
        print("[-] Couldn't get details of the IP.")

except requests.exceptions.RequestException as e:
    print(f"[-] Error of connection with the API of Intelligence: {e}")

print("\nProcess finished.")