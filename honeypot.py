import datetime
import json
import os
import socket
import threading

import paramiko

HOST, PORT = "0.0.0.0", 2222
LOG_FILE = "honeypot.jsonl"
KEY_FILE = "host_rsa.key"
BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
lock = threading.Lock()


def load_host_key():
    if os.path.exists(KEY_FILE):
        return paramiko.RSAKey(filename=KEY_FILE)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(KEY_FILE)
    return key


HOST_KEY = load_host_key()


def log_event(**data):
    data["ts"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with lock, open(LOG_FILE, "a") as f:
        f.write(json.dumps(data) + "\n")


class FakeSSH(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        log_event(event="login_attempt", src_ip=self.ip,
                  username=username, password=password)
        return paramiko.AUTH_FAILED  # zawsze odmawiamy


def handle(client, addr):
    ip, port = addr
    log_event(event="connection", src_ip=ip, src_port=port)
    transport = paramiko.Transport(client)
    transport.local_version = BANNER
    transport.add_server_key(HOST_KEY)
    try:
        transport.start_server(server=FakeSSH(ip))
        transport.join(60)
    except Exception as e:
        log_event(event="error", src_ip=ip, detail=str(e))
    finally:
        transport.close()
        log_event(event="disconnect", src_ip=ip)


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(100)
    print(f"[*] Honeypot nasłuchuje na {PORT}")
    while True:
        client, addr = sock.accept()
        threading.Thread(target=handle, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    main()