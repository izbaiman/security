
import win32ts
import smtplib
import time
import socket
import os
from datetime import datetime
from email.message import EmailMessage

# ==========================================
# 1. CONFIGURATION
# ==========================================
SENDER_EMAIL = " "
SENDER_PASSWORD = " "
RECEIVER_EMAIL = " "
MACHINE_NAME = socket.gethostname()
LOG_FILE = os.path.join(os.getcwd(), "login_debug_log.txt")


def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_message = f"[{timestamp}] {message}"
    print(clean_message.encode('ascii', 'ignore').decode('ascii'))
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(clean_message + "\n")
    except:
        pass


def send_email_alert(username, status_type):
    msg = EmailMessage()
    msg["Subject"] = f"SECURITY ALERT: {username} {status_type} on {MACHINE_NAME}"
    msg["From"] = f"Security Monitor <{SENDER_EMAIL}>"
    msg["To"] = RECEIVER_EMAIL

    content = (f"System Access Detected\n"
               f"---------------------\n"
               f"User Account: {username}\n"
               f"Event Type:   {status_type}\n"
               f"System:       {MACHINE_NAME}\n"
               f"Time:         {datetime.now().strftime('%Y-%m-%d %I:%M:%S %p')}")
    msg.set_content(content)

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.send_message(msg)
        log_event(f"SUCCESS: Email sent for {username} ({status_type})")
    except Exception as e:
        log_event(f"ERROR: Email failed: {e}")


def get_session_data():
    """Returns a dictionary of {SessionID: (Username, State)}"""
    sessions = {}
    try:
        for session in win32ts.WTSEnumerateSessions(0):
            sid = session['SessionId']
            state = session['State']
            # Query the username for this session
            user = win32ts.WTSQuerySessionInformation(0, sid, win32ts.WTSUserName)
            if user:
                sessions[sid] = {"user": user, "state": state}
    except Exception as e:
        log_event(f"Session Query Error: {e}")
    return sessions


def start_monitor():
    log_event("--- MONITOR STARTING (Tracking State Changes) ---")

    # Store the initial state of all sessions
    # State 0 = Active, State 4 = Disconnected (Locked)
    last_known_sessions = get_session_data()

    log_event(f"Initial users found: {[s['user'] for s in last_known_sessions.values()]}")

    while True:
        try:
            current_sessions = get_session_data()

            for sid, data in current_sessions.items():
                user = data['user']
                current_state = data['state']

                # 1. Check if this is a BRAND NEW Session ID (Fresh Login)
                if sid not in last_known_sessions:
                    if current_state == 0:  # If it starts as Active
                        log_event(f"DETECTED: Fresh Login - User: {user}")
                        send_email_alert(user, "FRESH LOGIN")

                # 2. Check if an EXISTING Session ID changed from Locked to Active (Unlock)
                else:
                    old_state = last_known_sessions[sid]['state']
                    if old_state != 0 and current_state == 0:
                        log_event(f"DETECTED: System Unlock - User: {user}")
                        send_email_alert(user, "SYSTEM UNLOCK / RE-LOGIN")

            last_known_sessions = current_sessions

        except Exception as e:
            log_event(f"LOOP ERROR: {e}")

        time.sleep(2)  # Frequent checking


if __name__ == "__main__":
    # RUN AS ADMINISTRATOR
    start_monitor()
