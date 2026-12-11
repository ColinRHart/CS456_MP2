#Login rate-limiting probe for Secure Notes (http://localhost:8000).

import re

import requests

BASE = "http://localhost:8000"
USERNAME = "user1"
CORRECT_PASSWORD = "User1-Notes-Dev!26"
ATTEMPTS = 30


def get_csrf(session):
    html = session.get(BASE + "/login").text
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def try_login(session, password):
    data = {"username": USERNAME, "password": password, "csrf_token": get_csrf(session)}
    return session.post(BASE + "/login", data=data, allow_redirects=False)


s = requests.Session()
print(f"Sending {ATTEMPTS} wrong passwords for {USERNAME}...")
codes = []
for i in range(1, ATTEMPTS + 1):
    r = try_login(s, f"wrong-password-{i}")
    codes.append(r.status_code)
    print(f"  attempt {i:2d}: {r.status_code}")

r = try_login(s, CORRECT_PASSWORD)
print(f"\nCorrect password after {ATTEMPTS} failures: {r.status_code} "
      f"(redirect to {r.headers.get('Location')})")

blocked = any(c == 429 for c in codes) or r.status_code != 303
print("\nRESULT:", "rate limiting detected" if blocked
      else "NO rate limiting - every attempt was accepted and the correct login still worked")
