import smtplib
import json
import time
from pathlib import Path
from email.message import EmailMessage

# ================= EMAIL CONFIGURATION =================
EMAIL_SENDER = "Sender_Email"
EMAIL_PASSWORD = "Gmail_App_Pass"
EMAIL_RECEIVER = "Receiver_Email"

# ================= FOLDER CONFIGURATION =================
BASE_DIR = Path(__file__).resolve().parent
META_FOLDER = BASE_DIR / "META"
STATE_FILE = BASE_DIR / ".sent_openvas_reports.json"

CHECK_INTERVAL = 5  # seconds


def load_sent_files():
    """Load the list of PDF reports that have already been emailed."""
    if STATE_FILE.exists():
        try:
            with open(STATE_FILE, "r") as file:
                return set(json.load(file))
        except (json.JSONDecodeError, OSError):
            print("[WARNING] Could not read sent-report history.")

    return set()


def save_sent_files(sent_files):
    """Save the list of emailed PDF reports."""
    with open(STATE_FILE, "w") as file:
        json.dump(sorted(sent_files), file, indent=4)


def wait_until_file_is_ready(pdf_path):
    """Wait until the PDF file size stops changing."""
    previous_size = -1
    stable_checks = 0

    while stable_checks < 3:
        try:
            current_size = pdf_path.stat().st_size
        except FileNotFoundError:
            return False

        if current_size > 0 and current_size == previous_size:
            stable_checks += 1
        else:
            stable_checks = 0

        previous_size = current_size
        time.sleep(2)

    return True


def send_pdf_report(pdf_path):
    """Send a PDF report as an email attachment."""
    msg = EmailMessage()
    msg["Subject"] = f"[OpenVAS Report] {pdf_path.name}"
    msg["From"] = EMAIL_SENDER
    msg["To"] = EMAIL_RECEIVER

    msg.set_content(
        f"""Hello,

A new OpenVAS vulnerability assessment report has been generated.

Report filename: {pdf_path.name}

Please find the PDF report attached.

Regards,
Network Traffic Analyzer
"""
    )

    with open(pdf_path, "rb") as file:
        pdf_data = file.read()

    msg.add_attachment(
        pdf_data,
        maintype="application",
        subtype="pdf",
        filename=pdf_path.name
    )

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(EMAIL_SENDER, EMAIL_PASSWORD)
        smtp.send_message(msg)

    print(f"[SUCCESS] Email sent: {pdf_path.name}")


def monitor_folder():
    """Monitor META for newly created PDF reports."""
    META_FOLDER.mkdir(parents=True, exist_ok=True)

    sent_files = load_sent_files()

    # On first run, mark existing PDFs as already processed.
    if not STATE_FILE.exists():
        existing_pdfs = {
            str(pdf.resolve())
            for pdf in META_FOLDER.glob("*.pdf")
        }

        if existing_pdfs:
            sent_files.update(existing_pdfs)
            save_sent_files(sent_files)
            print("[INFO] Existing PDFs will not be emailed again.")

    print(f"[INFO] Monitoring folder: {META_FOLDER}")
    print("[INFO] Waiting for new PDF reports. Press Ctrl+C to stop.")

    try:
        while True:
            for pdf_path in META_FOLDER.glob("*.pdf"):
                file_id = str(pdf_path.resolve())

                if file_id in sent_files:
                    continue

                print(f"[INFO] New PDF detected: {pdf_path.name}")

                if not wait_until_file_is_ready(pdf_path):
                    continue

                try:
                    send_pdf_report(pdf_path)
                    sent_files.add(file_id)
                    save_sent_files(sent_files)

                except Exception as error:
                    print(f"[ERROR] Failed to send {pdf_path.name}: {error}")

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\n[INFO] Monitoring stopped by user.")


if __name__ == "__main__":
    monitor_folder()
