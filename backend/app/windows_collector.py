import time
import xml.etree.ElementTree as ET

import requests
import win32evtlog

API_URL = "http://127.0.0.1:8000/events"
LOG_NAME = "Security"
FAILED_LOGIN = 4625
SUCCESSFUL_LOGIN = 4624
POLL_SECONDS = 5
MAX_EVENTS_PER_POLL = 20

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def get_event_data(event):
    """Return event ID, username, source IP, concise details, and record ID."""
    xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
    root = ET.fromstring(xml)

    event_id_text = root.findtext("e:System/e:EventID", namespaces=NS)
    record_id = root.findtext("e:System/e:EventRecordID", namespaces=NS)
    event_id = int(event_id_text)

    event_data = {}
    for item in root.findall("e:EventData/e:Data", NS):
        name = item.attrib.get("Name")
        if name:
            event_data[name] = item.text or ""

    username = event_data.get("TargetUserName") or event_data.get("SubjectUserName")
    print(f"[DEBUG] Event ID: {event_id}")
    print(f"[DEBUG] Available event fields: {list(event_data.keys())}")
    print(f"[DEBUG] TargetUserName: {event_data.get('TargetUserName')!r}")
    print(f"[DEBUG] SubjectUserName: {event_data.get('SubjectUserName')!r}")
    print(f"[DEBUG] LogonType: {event_data.get('LogonType')!r}")
    source_ip = event_data.get("IpAddress")
    logon_type = event_data.get("LogonType", "")

    if username in (None, "", "-"):
        return event_id, None, None, f"Windows Security Event ID {event_id}", record_id

    if source_ip in (None, "", "-") or source_ip in ("::1", "127.0.0.1"):
        source_ip = None

    # Avoid noisy built-in/service identities in the dashboard.
    ignored_names = {"SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"}
    if username.upper() in ignored_names or username.startswith(("DWM-", "UMFD-")):
        return event_id, None, None, f"Windows Security Event ID {event_id}", record_id

    details = f"Windows Security Event ID {event_id}"
    if logon_type:
        details += f"; LogonType={logon_type}"

    # Successful logon IDs include service/network logons; keep interactive types only.
    # 2 = interactive, 10 = remote interactive, 11 = cached interactive.
    if event_id == SUCCESSFUL_LOGIN and logon_type and logon_type not in {"2", "10", "11"}:
        return event_id, None, None, details, record_id

    return event_id, username[:100], source_ip, details[:1000], record_id


def send_event(event_type, username, source_ip, details):
    payload = {
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "details": details[:1000] if details else None,
        "log_source": "windows",
        "origin": "real",
    }

    try:
        response = requests.post(API_URL, json=payload, timeout=5)

        if response.status_code == 201:
            print(
                f"[SENT] {event_type}: {username} | "
                f"HTTP {response.status_code}"
            )
        else:
            print(
                f"[ERROR] HTTP {response.status_code}: "
                f"{response.text}"
            )

    except requests.RequestException as error:
        print(f"[ERROR] Backend ko event nahi bhej paye: {error}")


def main():
    print("Windows Security Log Collector started.")
    print(f"Sending events to: {API_URL}")
    print("Press Ctrl+C to stop.")

    query = "*[System[(EventID=4624 or EventID=4625)]]"
    seen_records = set()

    try:
        while True:
            try:
                handle = win32evtlog.EvtQuery(
                    LOG_NAME,
                    win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                    query,
                )
                events = win32evtlog.EvtNext(handle, MAX_EVENTS_PER_POLL, 1000, 0)
                print(f"[DEBUG] Windows se {len(events)} events mile.")
                print("[DEBUG] Events ko process kar raha hoon...")


                # Reverse the newest-first batch so events are ingested chronologically.
                for event in reversed(events):
                    try:
                        event_id, username, source_ip, details, record_id = get_event_data(event)
                        if not record_id or record_id in seen_records:
                            continue
                        seen_records.add(record_id)

                        if not username:
                            print(
                                f"[SKIP] Event ID={event_id}, Record ID={record_id}: "
        "username missing or event filtered."
                            )
                            continue

                        print(
                            f"[DEBUG] Processing Event ID={event_id}, "
    f"username={username}, source_ip={source_ip}"
                        )
                        if event_id == FAILED_LOGIN:
                            send_event("failed_login", username, source_ip, details)
                        elif event_id == SUCCESSFUL_LOGIN:
                            send_event("successful_login", username, source_ip, details)
                    except Exception as error:
                        print(f"[WARN] Event process nahi hua: {error}")

                # Keep the in-memory set bounded.
                if len(seen_records) > 5000:
                    seen_records = set(list(seen_records)[-1000:])
                time.sleep(POLL_SECONDS)
            except Exception as error:
                print(f"[ERROR] Windows logs read nahi hue: {error}")
                time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        print("\nCollector stopped.")


if __name__ == "__main__":
    main()
