#!/usr/bin/env python3

import subprocess
import smtplib
import os
import re
import time
import signal
from datetime import datetime
from email.message import EmailMessage

# ---------------- CONFIGURATION ----------------

INTERFACE = "eth0"
TARGET_IP = "Your_IP/Network"

SENDER_EMAIL = "Sender_Email"
RECEIVER_EMAIL = "Receiver_Email"
APP_PASSWORD = "YOUR_GMAIL_APP_PASSWORD"

BASE_DIR = os.path.expanduser("~/NetworkTrafficAnalyzer")
LOG_DIR = os.path.join(BASE_DIR, "snort_logs")
LOG_FILE = os.path.join(LOG_DIR, "live_services.log")

os.makedirs(LOG_DIR, exist_ok=True)

SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    139: "SMB",
    445: "SMB",
    3306: "MySQL",
}

ALERT_COOLDOWN = 30
last_alert_time = {}

# ---------------- EMAIL ----------------

def send_email(service, port, packet):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    message = EmailMessage()
    message["Subject"] = f"[FYP ALERT] {service} connection detected"
    message["From"] = SENDER_EMAIL
    message["To"] = RECEIVER_EMAIL

    message.set_content(
        f"""Network Service Detection Alert

Time: {timestamp}
Target: {TARGET_IP}
Service: {service}
Port: {port}

Captured packet:
{packet}

Note: This alert indicates detected network traffic.
It does not confirm that the target is vulnerable.
"""
    )

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as smtp:
            smtp.login(SENDER_EMAIL, APP_PASSWORD)
            smtp.send_message(message)

        print(f"[EMAIL SENT] {service} alert emailed to {RECEIVER_EMAIL}")

    except Exception as error:
        print(f"[EMAIL ERROR] {error}")


# ---------------- TCPDUMP ----------------

def run_tcpdump():
    command = [
        "tcpdump",
        "-lni", INTERFACE,
        "-nn",
        (
            f"host {TARGET_IP} and "
            "(tcp port 21 or tcp port 22 or tcp port 23 or "
            "tcp port 80 or tcp port 139 or tcp port 445 or tcp port 3306)"
        )
    ]

    while True:
        print(f"[START] Starting tcpdump on {INTERFACE}...")
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )

        try:
            for packet in process.stdout:
                packet = packet.strip()
                if not packet:
                    continue

                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                with open(LOG_FILE, "a", encoding="utf-8") as log:
                    log.write(f"[{timestamp}] {packet}\n")

                print(f"[PACKET] {packet}")

                # Match the destination port
                match = re.search(r"\.(\d+):", packet)
                if not match:
                    continue

                port = int(match.group(1))
                service = SERVICES.get(port)
                if not service:
                    continue

                key = (service, port)
                now = time.time()

                if now - last_alert_time.get(key, 0) < ALERT_COOLDOWN:
                    continue

                last_alert_time[key] = now

                alert = (
                    f"[ALERT] {service} (Port {port}) "
                    "connection attempt detected"
                )

                print(alert)

                with open(LOG_FILE, "a", encoding="utf-8") as log:
                    log.write(f"[{timestamp}] {alert}\n")

                send_email(service, port, packet)

        except KeyboardInterrupt:
            print("\n[STOP] Manual stop requested.")
            process.terminate()
            return

        finally:
            if process.poll() is None:
                process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()

        error = process.stderr.read().strip() if process.stderr else ""
        if error:
            print(f"[TCPDUMP ERROR] {error}")

        print("[INFO] tcpdump exited. Restarting in 3 seconds...")
        time.sleep(3)


if __name__ == "__main__":
    try:
        run_tcpdump()
    except KeyboardInterrupt:
        print("\n[STOPPED] Monitor stopped manually.")
