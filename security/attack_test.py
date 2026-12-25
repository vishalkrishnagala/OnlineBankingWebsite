"""Attack Paylum the way a tester would, against a private copy that is thrown away afterwards.

Run:  python security/attack_test.py      (needs Node 22.9+, uses only the Python standard library)
"""
import http.client, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time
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
        self.dir, self.lines = tempfile.mkdtemp(prefix="paylum-test-"), []
        clean = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "NODE_ENV", "APP_KEY")}
        self.proc = subprocess.Popen(["node", "server/index.js"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", env={**clean, "PORT": str(self.port), "DATA_DIR": self.dir, "EMAIL_OFF": "1", **env})
        threading.Thread(target=lambda: [self.lines.append(l) for l in self.proc.stdout], daemon=True).start()
        self.find(r"(running) at", 40)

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
        self.s, self.cookie, self.agent = server, "", agent

    def raw(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.s.port, timeout=30)
        c.request(method, path, body, {"User-Agent": self.agent, **({"Cookie": self.cookie} if self.cookie else {}), **(headers or {})})
        r = c.getresponse(); data = r.read()
        self.set_cookie = r.getheader("Set-Cookie") or ""
        if m := re.match(r"(paylum=[^;]+)", self.set_cookie): self.cookie = m.group(1)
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
        st, r = self.api("applications/loan", {"account": self.acc(), "type": "Personal Loan", "amount": amount, "years": 1}); assert st == 200, r
        return r

    def acc(self): return self.api("me")[1]["accounts"][0]["account_id"]
    def balance(self): return float(self.api("me")[1]["accounts"][0]["balance"])
    def bill(self, amount, **kw):
        return self.api("bills", {"from": self.acc(), "service": "Electricity", "provider": "TSSPDCL", "number": "12345678", "amount": amount, **kw})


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

    # --- race condition: 8 parallel payments of 900 after 6000 already spent, so at most 4 fit under the 10,000 OTP threshold
    before = b.balance()
    with ThreadPoolExecutor(8) as pool: codes = list(pool.map(lambda _: b.bill(900)[0], range(8)))
    check("Parallel payments cannot slip past the threshold", codes.count(200) == 4 and b.balance() == before - 3600, codes)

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
    st, r = a.api("applications/card", {"type": "Gold Card", "income": 50000})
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
    check("Login from a new device raises an alert", any("New device" in x["message"] for x in a.api("alerts")[1]))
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
    check("Account locks after 5 wrong passwords", x.login(PASSWORD)[0] == 401)
    check("Owner's open session survives the lock", v.api("me")[0] == 200)
    check("Owner is told about the lock", any("locked" in a["message"] for a in v.api("alerts")[1]))


def limit_suite(s):
    x = Client(s)
    codes = [x.api("auth/kid", {"email": f"u{i}@example.test"})[0] for i in range(8)]
    check("Rate limiter stops a flood of sign-in attempts", codes[:5] == [200] * 5 and codes[5:] == [429] * 3, codes)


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
    events = lambda: [a["event"] for a in x.api("security")[1]["activity"]]
    for _ in range(3): guess()
    check("Wrong old passwords are logged", events().count("PASSWORD_CHECK_FAILED") == 3, events())
    guess(); guess()
    check("Fifth wrong old password locks, logs and alerts", guess() == 429 and "ACCOUNT_LOCKED" in events()
          and any("locked" in a["message"] for a in x.api("alerts")[1]), events())
    check("Audit log chain still verifies", x.api("security")[1]["intact"] is True)


if __name__ == "__main__":
    start, servers = time.time(), []
    def run(suite, limit):
        s = Server(AUTH_LIMIT=str(limit)); servers.append(s)
        try: suite(s)
        except Exception as e: check(f"{suite.__name__} finished", False, repr(e))
        finally: s.stop()
    # Separate servers and databases, so the suites can run side by side.
    with ThreadPoolExecutor(4) as pool: list(pool.map(run, (main_suite, login_suite, limit_suite, review_suite), (1000, 1000, 5, 1000)))
    print(f"\n{passed} passed, {len(failed)} failed in {time.time() - start:.0f}s")
    sys.exit(bool(failed))
