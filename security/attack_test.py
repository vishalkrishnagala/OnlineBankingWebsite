"""Attack Paylum the way a tester would, against a private copy that is thrown away afterwards.

Run:  python security/attack_test.py      (needs Node 22.9+, uses only the Python standard library)
"""
import base64, hashlib, http.client, http.server, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "Test-" + secrets.token_hex(8)
passed, failed = 0, []


def check(name, ok, info=""):
    global passed
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else f"   -> {info}"))
    if ok: passed += 1
    else: failed.append(name)


class Server:
    """Starts the app. In development it prints CAPTCHAs and OTPs to its terminal; we read them there."""
    def __init__(self, **env):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]
        self.dir, self.env, self.lines = tempfile.mkdtemp(prefix="paylum-test-"), env, []
        self.start()

    def start(self):
        clean = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "NODE_ENV", "APP_KEY")}
        self.proc = subprocess.Popen(["node", "server/index.js"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", env={**clean, "PORT": str(self.port), "DATA_DIR": self.dir, "EMAIL_OFF": "1", **self.env})
        threading.Thread(target=lambda: [self.lines.append(l) for l in self.proc.stdout], daemon=True).start()
        self.find(r"(running) at", 40)

    def restart(self, while_down=lambda: None):
        self.proc.kill(); self.proc.wait(); self.lines.clear()
        while_down(); self.start()

    def find(self, pattern, wait=5):
        end = time.time() + wait
        while time.time() < end:
            for line in reversed(self.lines):
                if m := re.search(pattern, line): return m.group(1)
            time.sleep(0.02)
        raise RuntimeError("server did not print " + pattern + "\n" + "".join(self.lines[-15:]))

    def stop(self):
        self.proc.kill(); self.proc.wait(); shutil.rmtree(self.dir, ignore_errors=True)


class Client:
    def __init__(self, server, agent="attack-test"):
        self.s, self.cookie, self.device, self.agent = server, "", "", agent

    def raw(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.s.port, timeout=30)
        c.request(method, path, body, {"User-Agent": self.agent, "Cookie": "; ".join(filter(None, (self.cookie, self.device))), **(headers or {})})
        r = c.getresponse(); data = r.read()
        self.set_cookie = "\n".join(r.headers.get_all("Set-Cookie") or [])
        for value in r.headers.get_all("Set-Cookie") or []:
            if m := re.match(r"(paylum=[^;]+)", value): self.cookie = m.group(1)
            if m := re.match(r"(paylum-device=[^;]+)", value): self.device = m.group(1)
        return r.status, dict(r.getheaders()), data

    def api(self, path, body=None):
        status, _, data = self.raw("GET" if body is None else "POST", "/api/" + path, None if body is None else json.dumps(body),
                                   {} if body is None else {"Content-Type": "application/json", "X-Paylum": "1"})
        return status, json.loads(data)

    def captcha(self):
        i = self.api("auth/captcha")[1]["id"]
        return {"captchaId": i, "captcha": self.s.find(rf"CAPTCHA {i}: (\w+)")}

    def otp(self, email, body, path="auth/otp/verify"):
        return self.api(path, {**body, "otp": self.s.find(rf"OTP for {re.escape(email)}: (\d+)")})

    def approve(self, path, body):
        """Send a request, and approve it with the emailed OTP if the bank asks."""
        st, r = self.api(path, body)
        if "stepUp" not in r: return st, r
        time.sleep(0.05)
        return self.otp(self.email, {**body, "otpId": r["stepUp"]}, path)

    def signup(self, name, email):
        self.email = email
        st, r = self.api("auth/signup", {"full_name": name, "email": email, "phone": "9876543210", "dob": "1995-04-12", "gender": "Other",
            "aadhaar": "234567890123", "account_type": "Savings", "password": PASSWORD, **self.captcha()})
        assert st == 200, r
        st, r = self.otp(email, {"otpId": r["otpId"]}); assert st == 200, r
        self.number = r["accountNumber"]
        return self.login()

    def login(self, password=PASSWORD):
        st, r = self.api("auth/login", {"email": self.email, "password": password, **self.captcha()})
        if st != 200: return st, r
        time.sleep(0.05)
        return self.otp(self.email, {"otpId": r["otpId"]})

    def fund(self, amount=100000):
        assert self.api("profile", {"full_name": "Test User", "phone": "9876543210", "address": "12 MG Road, Hyderabad", "pan": "ABCDE1234F"})[0] == 200
        # ₹1 extra pays the first bill, which makes the electricity board a known payee.
        st, r = self.approve("applications/loan", {"account": self.acc(), "type": "Personal Loan", "amount": amount + 1, "years": 1}); assert st == 200, r
        st, b = self.approve("bills", self.bill_body(1)); assert st == 200, b
        return r

    def acc(self): return self.api("me")[1]["accounts"][0]["account_id"]
    def balance(self): return float(self.api("me")[1]["accounts"][0]["balance"])
    def bill_body(self, amount): return {"from": self.acc(), "service": "Electricity", "provider": "TSSPDCL", "number": "12345678", "amount": amount}
    def bill(self, amount): return self.api("bills", self.bill_body(amount))
    def events(self): return [a["event"] for a in self.api("security")[1]["activity"]]
    def alerted(self, words): return any(words in a["message"] for a in self.api("alerts")[1])


class FakePasskey:
    """A passkey in software (ES256), so a test can answer as the right device, the wrong device or a phishing site."""
    P = 2**256 - 2**224 + 2**192 + 2**96 - 1
    N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

    def __init__(self): self.key, self.id, self.count = secrets.randbelow(self.N - 1) + 1, secrets.token_bytes(32), 0
    @staticmethod
    def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    def add(self, a, b):
        if not a or not b: return a or b
        if a[0] == b[0] and (a[1] + b[1]) % self.P == 0: return None
        m = ((3 * a[0]**2 - 3) * pow(2 * a[1], -1, self.P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, self.P)) % self.P
        x = (m * m - a[0] - b[0]) % self.P
        return x, (m * (a[0] - x) - a[1]) % self.P

    def times(self, k):
        out, point = None, self.G
        while k:
            if k & 1: out = self.add(out, point)
            point, k = self.add(point, point), k >> 1
        return out

    def sign(self, data):
        e, k = int.from_bytes(hashlib.sha256(data).digest(), "big"), secrets.randbelow(self.N - 1) + 1
        x = self.times(k)[0] % self.N
        der = b"".join(b"\x02" + bytes([len(b)]) + b for b in (v.to_bytes(v.bit_length() // 8 + 1, "big") for v in (x, pow(k, -1, self.N) * (e + x * self.key) % self.N)))
        return b"\x30" + bytes([len(der)]) + der

    def answer(self, kind, challenge, origin, response):
        client = json.dumps({"type": "webauthn." + kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()
        self.count += 1
        head = hashlib.sha256(b"localhost").digest() + (b"\x45" if kind == "create" else b"\x05") + self.count.to_bytes(4, "big")
        return {"id": self.b64(self.id), "rawId": self.b64(self.id), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64(client), **{k: self.b64(v) for k, v in response(head, client).items()}}}

    def create(self, options, origin):
        x, y = (v.to_bytes(32, "big") for v in self.times(self.key))
        def response(head, _):
            auth = head + bytes(16) + b"\x00\x20" + self.id + b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + x + b"\x22\x58\x20" + y
            return {"attestationObject": b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" + bytes([len(auth)]) + auth}
        return self.answer("create", options["challenge"], origin, response)

    def get(self, options, origin):
        return self.answer("get", options["challenge"], origin,
            lambda head, client: {"authenticatorData": head, "signature": self.sign(head + hashlib.sha256(client).digest())})


def main_suite(s):
    a, b, anon = Client(s), Client(s), Client(s)
    a.signup("Asha Rao", "asha@example.test")
    cookie = a.set_cookie
    check("Session cookie is HttpOnly and SameSite=Strict", "HttpOnly" in cookie and "SameSite=Strict" in cookie, cookie)
    b.signup("Bala Iyer", "bala@example.test")
    loan = a.fund(); acc_a, acc_b = a.acc(), b.acc()
    check("Loan is credited to the account", a.balance() == 100000, a.balance())

    # --- A01 broken access control
    for p in ("me", "alerts", "security", "dues", f"accounts/{acc_a}/transactions", "kiddy/wallet?wallet=" + acc_a):
        check(f"No session: GET /{p.split('/')[0]} refused", anon.api(p)[0] == 401)
    check("Cannot read another customer's transactions", b.api(f"accounts/{acc_a}/transactions")[0] == 404)
    check("Cannot download another customer's statement", b.raw("GET", f"/api/accounts/{acc_a}/statement.pdf")[0] == 404)
    check("Cannot spend from another customer's account", b.api("bills", {"from": acc_a, "service": "Water", "provider": "HMWS", "number": "12345", "amount": 10})[0] == 404)
    check("Cannot transfer into another customer's account internally", a.api("transfers/internal", {"from": acc_a, "to": acc_b, "amount": 10})[0] == 404)
    check("...and that failed transfer was rolled back", a.balance() == 100000)
    check("Cannot pay down another customer's loan", b.api("loans/pay", {"from": acc_b, "loan": loan["loanId"], "amount": loan["emi"]})[0] == 400)
    check("Cannot close another customer's account", b.api("accounts/close", {"account_number": a.number})[0] == 404)

    # --- files that must never be served
    for p in ("/.env", "/package.json", "/server/security.js", "/data/dev.key", "/..%2f.env", "/vendor/bootstrap/..%2f..%2f..%2f.env"):
        st, _, body = anon.raw("GET", p)
        check(f"Not served: {p}", st in (400, 403, 404) and b"EMAILJS" not in body, st)

    # --- A03 injection
    check("SQL injection in login refused", anon.api("auth/login", {"email": "' OR 1=1 --@x.yy", "password": "x", **anon.captcha()})[0] in (400, 401))
    check("SQL injection in account id refused", a.raw("GET", "/api/accounts/%27%20OR%201=1--/transactions")[0] == 400)
    check("HTML in payee name refused", a.api("transfers/external", {"from": acc_a, "name": "<img src=x onerror=alert(1)>", "number": "123456789", "bank": "SBI", "ifsc": "SBIN0001234", "amount": 5, "via": "NEFT"})[0] == 400)
    check("Object in place of text refused", a.api("bills", {"from": {"$ne": 1}, "service": "Water", "provider": "X1", "number": "12345", "amount": 5})[0] == 400)

    # --- business logic
    for bad in (-500, 0, 0.001, "100", None, 1e300):
        check(f"Amount {bad!r} refused", a.bill(bad)[0] == 400)
    check("Cannot overspend", b.bill(1)[1].get("error") == "Insufficient balance.")
    check("24-hour limit enforced", "24-hour limit" in a.bill(60000)[1]["error"])

    # --- step-up OTP
    pay = {"from": acc_a, "name": "Ravi Kumar", "number": "123456789012", "bank": "SBI", "ifsc": "SBIN0001234", "amount": 100, "via": "IMPS"}
    st, r = a.api("transfers/external", pay)
    check("New payee needs an OTP", st == 403 and "stepUp" in r, r)
    st, r2 = a.otp(a.email, {**pay, "amount": 9000, "otpId": r["stepUp"]}, "transfers/external")
    check("OTP for ₹100 cannot approve ₹9,000", st == 400 and "different request" in r2["error"], r2)
    st, r = a.api("transfers/external", pay); time.sleep(0.05)
    code = s.find(rf"OTP for {a.email}: (\d+)")
    check("Correct OTP completes the payment", a.api("transfers/external", {**pay, "otpId": r["stepUp"], "otp": code})[0] == 200 and a.balance() == 99900)
    check("The same OTP cannot be replayed", a.api("transfers/external", {**pay, "otpId": r["stepUp"], "otp": code})[0] == 400)
    b.fund(); b.bill(6000)
    check("Splitting a large payment still triggers an OTP", b.bill(6000)[0] == 403)

    # --- race condition: 8 parallel payments of 1500 after 6000 already spent, so at most 2 fit under the 10,000 OTP threshold
    before = b.balance()
    with ThreadPoolExecutor(8) as pool: codes = list(pool.map(lambda _: b.bill(1500)[0], range(8)))
    check("Parallel payments cannot slip past the threshold", codes.count(200) == 2 and b.balance() == before - 3000, codes)

    # --- CSRF, headers, tokens
    st, _, _ = a.raw("POST", "/api/bills", "{}", {"Content-Type": "text/plain"})
    check("CSRF: plain cross-site form post blocked", st == 403)
    st, _, _ = a.raw("POST", "/api/bills", "{}", {"Content-Type": "application/json", "X-Paylum": "1", "Sec-Fetch-Site": "cross-site"})
    check("CSRF: cross-site fetch blocked", st == 403)
    _, h, _ = anon.raw("GET", "/login.html")
    csp = h.get("Content-Security-Policy", "")
    check("CSP allows no inline script", "script-src 'self';" in csp and "frame-ancestors 'none'" in csp, csp)
    check("nosniff and frame headers set", h.get("X-Content-Type-Options") == "nosniff" and h.get("X-Frame-Options") == "DENY")
    check("Server does not name its framework", "X-Powered-By" not in h)
    forged = Client(s); forged.cookie = "paylum=" + "A" * 43
    check("Made-up session token refused", forged.api("me")[0] == 401)
    st, h, body = a.raw("GET", f"/api/accounts/{acc_a}/statement.pdf")
    check("PDF statement is encrypted", st == 200 and body[:4] == b"%PDF" and b"/Encrypt" in body and a.number.encode() not in body)

    # --- data exposure
    me = json.dumps(a.api("me")[1])
    check("PAN masked, Aadhaar and hash never returned", "XXXXX1234F" in me and "ABCDE1234F" not in me and "aadhaar" not in me and "password" not in me)

    # --- kiddy wallet isolation
    kid_email = "kid@example.test"
    w = {"from": acc_a, "name": "Mini Rao", "email": kid_email, "phone": "9876543211", "amount": 500, "limit": 300}
    st, r = a.api("kiddy/wallets", w)
    if st == 403: time.sleep(0.05); st, r = a.otp(a.email, {**w, "otpId": r["stepUp"]}, "kiddy/wallets")
    before = a.balance()
    kid = Client(s); _, r = kid.api("auth/kid", {"email": kid_email})
    check("Child can sign in with OTP", kid.otp(kid_email, {"otpId": r["otpId"]})[0] == 200)
    check("Child cannot open the parent's account", kid.api("me")[0] == 401)
    check("Child can spend", kid.api("kiddy/spend", {"type": "Games", "amount": 200})[0] == 200)
    check("...without charging the parent twice", a.balance() == before)
    check("Child monthly limit enforced", "limit" in kid.api("kiddy/spend", {"type": "Games", "amount": 200})[1]["error"])
    wid = a.api("kiddy/wallets")[1][0]["wallet_id"]
    check("Another parent cannot open the wallet", b.api("kiddy/wallet?wallet=" + wid)[0] == 404)
    a.api("kiddy/update", {"wallet": wid, "active": False})
    check("Freezing the wallet signs the child out", kid.api("kiddy/wallet")[0] == 401)

    # --- cards and dues
    st, r = a.approve("applications/card", {"type": "Gold Card", "income": 50000})
    check("Card bill can be paid with the right number only", st == 200
          and a.api("cards/pay", {"from": acc_a, "card": "4111111111111111", "amount": 100})[0] == 400
          and a.api("cards/pay", {"from": acc_a, "card": r["card"], "amount": 100})[0] == 200, r)
    due = a.api("dues")[1]["total"]
    check("Pay-all clears the dues", a.api("dues/pay-all", {"from": acc_a})[1].get("paid") == due and a.api("dues")[1]["total"] == 0)

    # --- freeze, sessions, audit
    a.api("security/freeze", {"frozen": True})
    check("Frozen account cannot pay", a.bill(10)[0] == 403 and "frozen" in a.bill(10)[1]["error"])
    st, r = a.api("security/freeze", {"frozen": False}); time.sleep(0.05)
    check("Unfreezing needs an OTP", st == 403 and a.otp(a.email, {"frozen": False, "otpId": r["stepUp"]}, "security/freeze")[0] == 200, r)
    a2 = Client(s, "another-device"); a2.email = a.email; a2.login()
    check("Login from a new device raises an alert", a.alerted("New device"))
    check("Weak password refused", a.api("password", {"old": PASSWORD, "password": "short"})[0] == 400)
    new = "New-" + secrets.token_hex(8)
    check("Password change signs out other devices", a.api("password", {"old": PASSWORD, "password": new})[0] == 200 and a2.api("me")[0] == 401 and a.api("me")[0] == 200)
    check("Audit log chain verifies", a.api("security")[1]["intact"] is True)
    old = a.cookie; a.api("auth/logout", {}); a.cookie = old
    check("Old cookie is dead after logout", a.api("me")[0] == 401)
    check("No server errors during the attack", not any("Error" in l or "error:" in l for l in s.lines), [l for l in s.lines if "rror" in l][:3])


def login_suite(s):
    v, x = Client(s), Client(s)
    v.signup("Vic Tim", "victim@example.test")
    _, unknown = x.api("auth/login", {"email": "nobody@example.test", "password": "wrong-password", **x.captcha()})
    x.email = v.email
    _, wrong = x.login("wrong-password")
    check("Login does not reveal which emails exist", unknown == wrong, (unknown, wrong))
    check("Wrong CAPTCHA refused", "CAPTCHA" in x.api("auth/login", {"email": v.email, "password": PASSWORD, **x.captcha(), "captcha": "nope"})[1]["error"])
    c = x.captcha(); x.api("auth/login", {"email": v.email, "password": "wrong-password", **c})
    check("CAPTCHA cannot be reused", "CAPTCHA" in x.api("auth/login", {"email": v.email, "password": PASSWORD, **c})[1]["error"])
    reset = lambda number: x.api("auth/reset", {"email": v.email, "account": number, **x.captcha()})
    st1, r1 = reset("2010000000000"); st2, r2 = reset(v.number)
    check("Password reset does not reveal which accounts exist", st1 == st2 == 200 and r1.keys() == r2.keys())
    real = s.find(rf"OTP for {v.email}: (\d+)")
    wrong_code = "000000" if real != "000000" else "111111"
    for _ in range(5): x.api("auth/reset/confirm", {"otpId": r2["otpId"], "otp": wrong_code, "password": PASSWORD})
    check("OTP dies after 5 wrong guesses", x.api("auth/reset/confirm", {"otpId": r2["otpId"], "otp": real, "password": PASSWORD})[0] == 400)
    for _ in range(3): x.login("wrong-password")
    check("New devices are locked after 5 wrong passwords", x.login(PASSWORD)[0] == 401)
    check("Owner's open session survives the lock", v.api("me")[0] == 200)
    v.api("auth/logout", {}); v.cookie = ""
    check("...but the owner can still login from a known browser", v.login()[0] == 200)
    check("Owner is told about the lock", v.alerted("locked"))


def limit_suite(s):
    x = Client(s)
    codes = [x.api("auth/kid", {"email": f"u{i}@example.test"})[0] for i in range(8)]
    check("Rate limiter stops a flood of sign-in attempts", codes[:5] == [200] * 5 and codes[5:] == [429] * 3, codes)
    s.restart()
    check("Restarting the server does not reset the limit", x.api("auth/kid", {"email": "u9@example.test"})[0] == 429)


def review_suite(s):
    """Gaps found by hand after every earlier check had passed. At least one check per gap failed before its fix."""
    x = Client(s); x.signup("Rev Iew", "review@example.test"); x.fund(); acc = x.acc()

    # Two people can share a name, so approval has to follow the account number.
    pay = {"from": acc, "name": "John Smith", "account": "GB29NWBK60161331926819", "currency": "GBP", "amount": 100}
    check("International transfer without an account number refused", x.api("transfers/international", {k: v for k, v in pay.items() if k != "account"})[0] == 400)
    st, r = x.api("transfers/international", pay); time.sleep(0.05)
    if st == 403: st, r = x.otp(x.email, {**pay, "otpId": r["stepUp"]}, "transfers/international")
    check("Approved international payee needs no second OTP", st == 200 and x.api("transfers/international", {**pay, "account": "gb29 nwbk 6016 1331 9268 19"})[0] == 200, (st, r))
    st, r = x.api("transfers/international", {**pay, "account": "GB94BARC10201530093459", "amount": 5000})
    check("Same name with another account needs a new OTP", st == 403 and "new payee" in r["error"], (st, r))

    # A child's wallet is a payment to another person, so a new one must be approved like any new payee.
    w = {"from": acc, "name": "Not Achild", "email": "stranger@example.test", "phone": "9876543211", "amount": 9000, "limit": 9000}
    before = x.balance()
    st, r = x.api("kiddy/wallets", w); time.sleep(0.05)
    check("New child wallet needs an OTP", st == 403 and "new payee" in r["error"], (st, r))
    check("...and no money leaves before it", x.balance() == before and x.api("kiddy/wallets")[1] == [], x.balance())
    check("Child wallet opens with the OTP", "stepUp" in r and x.otp(x.email, {**w, "otpId": r["stepUp"]}, "kiddy/wallets")[0] == 200)

    # A stolen session must not be able to guess the password unnoticed.
    guess = lambda: x.api("password", {"old": "wrong-password", "password": PASSWORD})[0]
    for _ in range(3): guess()
    check("Wrong old passwords are logged", x.events().count("PASSWORD_CHECK_FAILED") == 3, x.events())
    guess()
    check("Fifth wrong old password ends the session", guess() == 401 and x.api("me")[0] == 401)
    x.login()
    check("...and is logged and alerted", "SESSION_ENDED" in x.events() and x.alerted("wrong passwords on the change password page"), x.events())
    check("Audit log chain still verifies", x.api("security")[1]["intact"] is True)



def approval_suite(s):
    """Everything a stolen session could do quietly must need approval, be logged, or both."""
    x = Client(s); x.signup("App Rover", "approve@example.test"); acc = x.acc()
    x.api("profile", {"full_name": "Test User", "phone": "9876543210", "address": "12 MG Road, Hyderabad", "pan": "ABCDE1234F"})
    loan = {"account": acc, "type": "Personal Loan", "amount": 100000, "years": 1}
    check("Loan needs an OTP", x.api("applications/loan", loan)[0] == 403 and x.balance() == 0)
    check("Loan is paid out with the OTP", x.approve("applications/loan", loan)[0] == 200 and x.balance() == 100000)
    st, r = x.api("applications/card", {"type": "Gold Card", "income": 50000})
    check("Credit card needs an OTP", st == 403 and "card" not in r, r)
    top_up = {"from": acc, "service": "Mobile", "number": "9123456789", "amount": 100}
    check("Recharge of a new number needs an OTP", x.api("bills", top_up)[0] == 403)
    check("A number already approved does not", x.approve("bills", top_up)[0] == 200 and x.api("bills", top_up)[0] == 200)
    check("Another number needs its own OTP", "new payee" in x.api("bills", {**top_up, "number": "9123456780"})[1].get("error", ""))

    off = {"balance": False, "transaction": False, "offers": False}
    check("Turning off alerts needs an OTP", x.api("preferences", off)[0] == 403 and x.api("me")[1]["transaction_alerts"] is True)
    check("...and is logged and alerted", x.approve("preferences", off)[0] == 200 and "ALERTS_CHANGED" in x.events() and x.alerted("alert settings were changed"))

    pay = {"from": acc, "name": "Ravi Kumar", "number": "123456789012", "bank": "SBI", "ifsc": "SBIN0001234", "amount": 100, "via": "IMPS"}
    st, r = x.api("transfers/external", pay)
    for _ in range(3): x.api("transfers/external", {**pay, "otpId": r["stepUp"], "otp": "wrong"})
    check("Wrong payment OTPs are logged and alerted", x.events().count("OTP_FAILED") == 3 and x.alerted("3 wrong OTPs"), x.events())

    x.approve("kiddy/wallets", {"from": acc, "name": "Mia Test", "email": "mia@example.test", "phone": "9123456780", "amount": 100, "limit": 500})
    w = x.api("kiddy/wallets")[1][0]["wallet_id"]
    check("Raising a child's limit needs an OTP, lowering it does not",
          [x.api("kiddy/update", {"wallet": w, "limit": n})[0] for n in (900, 400)] == [403, 200])

    # OTP requests are counted per sender, but one sender still cannot flood an inbox.
    codes = [x.api("auth/kid", {"email": "someone@example.test"})[0] for _ in range(6)]
    check("One sender cannot flood an address with OTPs", codes == [200] * 5 + [429], codes)


def passkey_suite(s):
    x, key, home, fake = Client(s), FakePasskey(), f"http://localhost:{s.port}", "http://paylum-bank.example"
    x.signup("Pass Key", "passkey@example.test"); x.fund()
    old = Client(s, "old-device"); old.email = x.email; old.login()

    check("Adding a passkey needs an OTP", x.api("security/passkeys/start", {})[0] == 403)
    check("Malformed IDs refused cleanly", x.api("security/passkeys", {"passkeyId": "-" * 36})[0] == 400
          and x.api("auth/login", {"email": x.email, "password": PASSWORD, "captchaId": "-" * 36, "captcha": "x"})[0] == 400
          and x.api("auth/otp/verify", {"otpId": "-" * 36, "otp": "123456"})[0] == 400)
    st, r = x.approve("security/passkeys/start", {})
    check("Passkey made on a phishing site refused", x.api("security/passkeys", {"passkeyId": r["passkeyId"], "credential": key.create(r["options"], fake)})[0] == 400)
    st, r = x.approve("security/passkeys/start", {})
    st, out = x.api("security/passkeys", {"passkeyId": r["passkeyId"], "credential": key.create(r["options"], home)})
    check("Passkey can be added", st == 200 and len(x.api("security")[1]["passkeys"]) == 1, out)
    check("...and signs out devices that used weaker login", old.api("me")[0] == 401)

    def start():
        s.lines.clear()
        c = Client(s); r = c.api("auth/login", {"email": x.email, "password": PASSWORD, **c.captcha()})[1]
        return c, r["otpId"], r.get("passkey")
    verify = lambda c, i, answer: c.api("auth/otp/verify", {"otpId": i, "otp": answer})[0]
    c, i, options = start(); time.sleep(0.2)
    check("Login asks for the passkey and sends no OTP", options and not any("OTP for" in l for l in s.lines), s.lines)
    c.api("auth/otp/resend", {"otpId": i}); time.sleep(0.2)
    check("Resend cannot switch back to an OTP", not any("OTP for" in l for l in s.lines) and verify(c, i, "123456") == 400)
    check("Answer from a phishing site refused", verify(c, i, key.get(options, fake)) == 400)
    other = FakePasskey(); other.id = key.id
    check("Answer signed with another key refused", verify(c, i, other.get(options, home)) == 400)
    answer = key.get(options, home)
    check("Right passkey logs in", verify(c, i, answer) == 200 and c.api("me")[0] == 200)
    check("The same answer cannot be replayed", verify(c, i, answer) == 400)
    c2, i2, _ = start()
    check("...or used for a new login", verify(c2, i2, answer) == 400)

    pay = {"from": x.acc(), "name": "Ravi Kumar", "number": "123456789012", "bank": "SBI", "ifsc": "SBIN0001234", "amount": 100, "via": "IMPS"}
    st, r = x.api("transfers/external", pay)
    check("Passkey for ₹100 cannot approve ₹9,000", x.api("transfers/external", {**pay, "amount": 9000, "otpId": r["stepUp"], "otp": key.get(r["passkey"], home)})[0] == 400)
    st, r = x.api("transfers/external", pay)
    check("Passkey approves the exact payment", x.api("transfers/external", {**pay, "otpId": r["stepUp"], "otp": key.get(r["passkey"], home)})[0] == 200)
    body = {"id": key.b64(key.id)}
    st, r = x.api("security/passkeys/remove", body)
    check("Removing a passkey needs that passkey", st == 403 and "passkey" in r
          and x.api("security/passkeys/remove", {**body, "otpId": r["stepUp"], "otp": key.get(r["passkey"], home)})[0] == 200, r)


def audit_suite(_):
    """Tamper with the database directly, as someone who has broken into it would."""
    received = []
    class Collector(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"]))))); self.send_response(204); self.end_headers()
        def log_message(self, *_): pass
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector); threading.Thread(target=web.serve_forever, daemon=True).start()
    s = Server(AUTH_LIMIT="1000", AUDIT_URL=f"http://127.0.0.1:{web.server_port}", AUDIT_TOKEN="test-token")
    try:
        x = Client(s); x.signup("Aud It", "audit@example.test"); time.sleep(0.2)
        check("Audit entries are sent to a second system", [e["event"] for _, e in received] == ["SIGNUP", "LOGIN"] and received[0][0] == "Bearer test-token", received)
        c = x.captcha()
        s.restart()
        check("CAPTCHA answers are kept by the database, not one server", "CAPTCHA" not in x.api("auth/login", {"email": x.email, "password": "wrong-password", **c})[1]["error"])
        check("Untouched log still verifies after a restart", x.api("security")[1]["intact"] is True)
        def delete_newest():
            js = ("import {PGlite} from '@electric-sql/pglite'; const d = await PGlite.create(process.argv[1]);"
                  "await d.exec('ALTER TABLE paylum.audit_log DISABLE TRIGGER audit_append_only; DELETE FROM paylum.audit_log WHERE seq=(SELECT max(seq) FROM paylum.audit_log); ALTER TABLE paylum.audit_log ENABLE TRIGGER audit_append_only'); await d.close();")
            subprocess.run(["node", "--input-type=module", "-e", js, s.dir + "/pg"], cwd=ROOT, check=True)
        s.restart(delete_newest)
        check("Deleting the newest log entry is detected", x.api("security")[1]["intact"] is False)
        x.api("security/signout", {"ref": "others"})
        check("...even after new entries are added", x.api("security")[1]["intact"] is False)
    finally:
        s.stop(); web.shutdown()


if __name__ == "__main__":
    start = time.time()
    def run(suite, limit):
        s = Server(AUTH_LIMIT=str(limit)) if limit else None
        try: suite(s)
        except Exception as e: check(f"{suite.__name__} finished", False, repr(e))
        finally: s and s.stop()
    # Separate servers and databases, so the suites can run side by side.
    with ThreadPoolExecutor(4) as pool: list(pool.map(run, (main_suite, login_suite, audit_suite, passkey_suite, review_suite, approval_suite, limit_suite), (1000, 1000, None, 1000, 1000, 1000, 5)))
    print(f"\n{passed} passed, {len(failed)} failed in {time.time() - start:.0f}s")
    sys.exit(bool(failed))
