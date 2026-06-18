import socket
import sqlite3
import threading
from datetime import datetime

HOST = "0.0.0.0"
DB_FILE = "honeypot_memory.db"

# Each fake service: port number + the banner it shows + a label for logging
SERVICES = [
    {"port": 2222, "banner": "Welcome to internal-server-01\r\n", "label": "fake-ssh"},
    {"port": 2121, "banner": "220 FTP server ready\r\n", "label": "fake-ftp"},
    {"port": 8080, "banner": "HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n", "label": "fake-http"},
]

def init_db():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            src_port INTEGER,
            service TEXT,
            username TEXT,
            password TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_attempt(ip, port, service, username, password):
    conn = sqlite3.connect(DB_FILE)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO attempts (timestamp, src_ip, src_port, service, username, password) VALUES (?,?,?,?,?,?)",
        (timestamp, ip, port, service, username, password)
    )
    conn.commit()
    conn.close()
    print(f"[MEMORY SAVED] {service} | {ip}:{port} -> username='{username}' password='{password}'")

def handle_client(client_socket, addr, service_info):
    ip, port = addr
    label = service_info["label"]
    try:
        client_socket.send(service_info["banner"].encode())
        client_socket.send(b"login: ")
        username = client_socket.recv(1024).decode(errors="ignore").strip()

        client_socket.send(b"password: ")
        password = client_socket.recv(1024).decode(errors="ignore").strip()

        client_socket.send(b"\r\nAccess denied.\r\n")

        save_attempt(ip, port, label, username, password)

    except Exception as e:
        print(f"[ERROR] {label} {ip}: {e}")
    finally:
        client_socket.close()

def start_service(service_info):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, service_info["port"]))
    server.listen(5)
    print(f"[{service_info['label']}] listening on {HOST}:{service_info['port']}")

    while True:
        client_socket, addr = server.accept()
        print(f"[{service_info['label']}] Connection from {addr[0]}:{addr[1]}")
        handle_client(client_socket, addr, service_info)

def start_honeypot():
    init_db()
    threads = []
    for service in SERVICES:
        t = threading.Thread(target=start_service, args=(service,), daemon=True)
        t.start()
        threads.append(t)

    print("All honeypot services started. Press Ctrl+C to stop.")
    for t in threads:
        t.join()

if __name__ == "__main__":
    start_honeypot()
