import hmac, hashlib, json, time, urllib.request, urllib.error

URL = "http://localhost:8080/api/data"
SECRET = b"super_secret_key_for_hmac_validation"
VALID_CERT = "VALID_CLIENT_CERT_X509"

def send(name, payload, cert, sig):
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if cert is not None:
        headers["X-Client-Cert"] = cert
    if sig is not None:
        headers["X-HMAC-Signature"] = sig
    req = urllib.request.Request(URL, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            print(f"[OK {r.status}] {name}: {r.read().decode()}")
    except urllib.error.HTTPError as e:
        print(f"[BLOCKED {e.code}] {name}: {e.read().decode()}")

body_ok = {"action": "transfer", "amount": 100}
sig_ok = hmac.new(SECRET, json.dumps(body_ok).encode(), hashlib.sha256).hexdigest()

print("=== Запуск сценариев тестирования паттерна защиты (УБИ.069) ===")
for i in range(5):
    send(f"Легитимный запрос #{i+1}", body_ok, VALID_CERT, sig_ok)
    time.sleep(0.2)

for i in range(4):
    send(f"Атака ARP-spoofing / MITM (подмена HMAC) #{i+1}", {"action": "transfer", "amount": 99999}, VALID_CERT, sig_ok)
    time.sleep(0.2)

for i in range(4):
    send(f"Атака MAC-spoofing (поддельный mTLS) #{i+1}", body_ok, "FAKE_CERT_ATTACKER", sig_ok)
    time.sleep(0.2)

send("Запрос без сертификата (MISSING_CERT)", body_ok, None, sig_ok)
send("Запрос без HMAC-подписи (MISSING_HMAC)", body_ok, VALID_CERT, None)
print("=== Тестирование завершено (15 сценариев) ===")
