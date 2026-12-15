import re

alert_file = "snort_logs/alerts.txt"

with open(alert_file, "r") as file:
    lines = file.readlines()

print("\n========= DETECTED ALERT ===========\n")

for line in lines:
    if "FYP ICMP Ping Detected" in line:
        ip_match = re.search(
            r'(\d+\.\d+\.\d+\.\d+)\s->\s(\d+\.\d+\.\d+\.\d+)',
            line
        )

        if ip_match:

            src_ip = ip_match.group(1)
            dst_ip = ip_match.group(2)

            print(f"Alert   : FYP ICMP Ping Detected")
            print(f"Source IP   : {src_ip}")
            print(f"Target IP   : {dst_ip}")
            print("-"*40)
