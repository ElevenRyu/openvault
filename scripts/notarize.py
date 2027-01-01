#!/usr/bin/env python3
"""Notarize one zip with Apple's Notary API and wait for the answer.

    notarize.py SECRET KEY_ID ISSUER_ID FILE.zip

SECRET is the name in openvault of the App Store Connect key. `notarytool` insists on
a regular file for it; here it is never written to disk or passed as an argument. Nor
does it stay around: any program of the same user can read the environment a process
was started with (`ps -E`) for as long as that process lives, and Apple can take hours.
So `openvault run` only starts a shell that hands the key over a pipe and ends, and the
tokens for the whole wait are signed at once. After that, no process has the key.

API: https://developer.apple.com/documentation/notaryapi
"""

import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://appstoreconnect.apple.com/notary/v2/submissions"
# Usually minutes, but it can be hours for a team's first programs.
WAIT = 24 * 60 * 60
# Apple accepts a token for 20 minutes at most. There is a new one every 5 minutes, so
# three or four are good at any time.
LIFE, STEP = 20 * 60, 5 * 60


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw_signature(der):
    """ECDSA P-256: DER SEQUENCE { r, s } -> r || s, 32 bytes each, as JWT wants."""
    numbers, at = [], 2
    for _ in range(2):
        size = der[at + 1]
        numbers.append(int.from_bytes(der[at + 2 : at + 2 + size], "big"))
        at += 2 + size
    return b"".join(n.to_bytes(32, "big") for n in numbers)


def read_key(secret):
    """The key, by way of a shell that exists for a moment. macOS does not show the
    environment of its own /bin/sh to others, and the pipe has no name to open."""
    read, write = os.pipe()
    try:
        # The shell ends before anybody reads: a key fits into the pipe.
        ran = subprocess.run(
            ["openvault", "run", "--clean-env", "--only", f"ASC_KEY_P8={secret}", "--"]
            + ["/bin/sh", "-c", f"printf %s \"$ASC_KEY_P8\" >&{write}"],
            pass_fds=[write],
        )
        # openvault's session agent may hold the other end: do not wait for its end.
        os.set_blocking(read, False)
        key = os.read(read, 65536) if ran.returncode == 0 else b""
    except BlockingIOError:
        key = b""
    finally:
        os.close(write)
        os.close(read)
    if not key:
        sys.exit("notarize: openvault did not hand over the App Store Connect key")
    return key.strip() + b"\n"


def token(key, key_id, issuer, start):
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    claims = {"iss": issuer, "iat": start, "exp": start + LIFE, "aud": "appstoreconnect-v1"}
    text = ".".join(b64(json.dumps(p).encode()) for p in (header, claims))
    # A PKCS#8 P-256 key is ~250 bytes: it fits in the pipe before openssl reads.
    read, write = os.pipe()
    try:
        os.write(write, key)
        os.close(write)
        der = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", f"/dev/fd/{read}"],
            input=text.encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            pass_fds=[read],
            env={},
        )
    finally:
        os.close(read)
    if der.returncode != 0:
        sys.exit("notarize: the App Store Connect key is not a usable private key")
    return text + "." + b64(raw_signature(der.stdout))


def request(url, method="GET", body=None, headers=None):
    r = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    with urllib.request.urlopen(r, timeout=120) as answer:
        return answer.read()


def upload(data, s3, region="us-west-2"):
    """PUT to S3 with Signature Version 4."""
    host = f"{s3['bucket']}.s3.{region}.amazonaws.com"
    path = "/" + urllib.parse.quote(s3["object"])
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    digest = hashlib.sha256(data).hexdigest()
    headers = {
        "host": host,
        "x-amz-content-sha256": digest,
        "x-amz-date": stamp,
        "x-amz-security-token": s3["awsSessionToken"],
    }
    names = ";".join(headers)
    lines = "".join(f"{k}:{v}\n" for k, v in headers.items())
    canonical = f"PUT\n{path}\n\n{lines}\n{names}\n{digest}"
    scope = f"{day}/{region}/s3/aws4_request"
    hashed = hashlib.sha256(canonical.encode()).hexdigest()
    to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashed}"
    key = ("AWS4" + s3["awsSecretAccessKey"]).encode()
    for part in (day, region, "s3", "aws4_request", to_sign):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={s3['awsAccessKeyId']}/{scope}, "
        f"SignedHeaders={names}, Signature={key.hex()}"
    )
    request(f"https://{host}{path}", "PUT", data, headers)


def patiently(call, until):
    """`call(n)` until it works; n counts how often Apple said 401. Gives up when it is
    `until`, on the sixth 401, and at once on any other refusal."""
    refused = 0
    while True:
        try:
            return call(refused)
        # No connection, half an answer, not JSON, or JSON without what it should have.
        except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError) as e:
            code = getattr(e, "code", None)
            refused += code == 401
            final = code is not None and code not in (401, 408, 429) and code < 500
            if final or refused > 5 or time.time() > until:
                raise
            print(f"notarize: trying again ({code or type(e).__name__})", flush=True)
        time.sleep(30)


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: notarize.py SECRET KEY_ID ISSUER_ID FILE.zip")
    secret, key_id, issuer, file = sys.argv[1:]
    with open(file, "rb") as f:
        data = f.read()

    key = read_key(secret)
    # A minute back, in case Apple's clock is behind ours, and two older ones for a 401;
    # an hour more for the log.
    first = int(time.time()) - 60 - 2 * STEP
    starts = range(first, first + 2 * STEP + WAIT + 3600, STEP)
    tokens = [token(key, key_id, issuer, start) for start in starts]
    del key

    def api(path="", body=None, refused=0):
        # After a 401 another token: each time the one before, which is still good.
        at = (int(time.time()) - 60 - first) // STEP - refused % 3
        headers = {"Authorization": "Bearer " + tokens[min(max(at, 0), len(tokens) - 1)]}
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        return json.loads(request(API + path, "POST" if body else "GET", body, headers))["data"]

    soon = time.time() + 600
    submit = {
        "submissionName": os.path.basename(file),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    def start(refused):
        answer = api(body=submit, refused=refused)
        return answer["id"], answer["attributes"]

    submission, s3 = patiently(start, soon)
    print(f"notarize: submission {submission}", flush=True)
    patiently(lambda _: upload(data, s3), soon)

    until = time.time() + WAIT

    def look(refused):
        return api("/" + submission, refused=refused)["attributes"]["status"]

    status = "In Progress"
    while status == "In Progress":
        if time.time() > until:
            sys.exit(f"notarize: no answer yet for submission {submission}")
        time.sleep(10)
        status = patiently(look, until)
    print(f"notarize: {status}", flush=True)

    # Apple: always read the log, it can hold warnings about the next submission.
    def read_log(refused):
        where = api(f"/{submission}/logs", refused=refused)["attributes"]["developerLogUrl"]
        log = json.loads(request(where))
        return log.get("statusSummary"), [
            f"{i.get('severity')}: {i.get('message')}" for i in log.get("issues") or []
        ]

    try:
        summary, issues = patiently(read_log, time.time() + 300)
    except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError) as e:
        # The verdict is what counts.
        summary, issues = None, [f"could not read Apple's log of {submission}: {e}"]
    for issue in issues:
        print(f"notarize: {issue}")
    if status != "Accepted":
        sys.exit(f"notarize: not accepted: {summary or status}")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        text = e.read(2000).decode(errors="replace")
        sys.exit(f"notarize: HTTP {e.code} from {urllib.parse.urlsplit(e.url).hostname}: {text}")
    except (OSError, http.client.HTTPException, ValueError, LookupError) as e:
        sys.exit(f"notarize: {type(e).__name__}: {e}")
