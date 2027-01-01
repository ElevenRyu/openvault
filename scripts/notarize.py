#!/usr/bin/env python3
"""Notarize one zip with Apple's Notary API and wait for the answer.

    ASC_KEY_P8=... notarize.py KEY_ID ISSUER_ID FILE.zip

`notarytool` insists on a regular file for the App Store Connect key. Here the key
comes from the environment (`openvault run` puts it there) and reaches openssl
through a pipe, so it is never written to disk or passed as an argument.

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
# Usually minutes, but it can be hours for a team's first programs. Only this API says
# that Apple rejected something, so the key stays in this process until it answers.
WAIT_SECONDS = 24 * 60 * 60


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


def token(key, key_id, issuer):
    now = int(time.time())
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    claims = {"iss": issuer, "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1"}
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
        sys.exit("notarize: ASC_KEY_P8 is not a usable private key")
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


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: notarize.py KEY_ID ISSUER_ID FILE.zip")
    key_id, issuer, file = sys.argv[1:]
    key = os.environ.pop("ASC_KEY_P8", "").strip().encode() + b"\n"
    with open(file, "rb") as f:
        data = f.read()

    def api(path="", body=None):
        headers = {"Authorization": "Bearer " + token(key, key_id, issuer)}
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        return json.loads(request(API + path, "POST" if body else "GET", body, headers))

    name = os.path.basename(file)
    answer = api(
        body={"submissionName": name, "sha256": hashlib.sha256(data).hexdigest()}
    )["data"]
    submission = answer["id"]
    print(f"notarize: submission {submission}", flush=True)
    upload(data, answer["attributes"])

    status, deadline = "In Progress", time.monotonic() + WAIT_SECONDS
    while status == "In Progress":
        if time.monotonic() > deadline:
            sys.exit(f"notarize: no answer yet for submission {submission}")
        time.sleep(10)
        try:
            status = api("/" + submission)["data"]["attributes"]["status"]
        except urllib.error.HTTPError as e:
            if e.code < 500:
                raise
        except (OSError, http.client.HTTPException):
            pass  # the network went away for a moment
    print(f"notarize: {status}", flush=True)

    # Apple: always read the log, it can hold warnings about the next submission.
    url = api(f"/{submission}/logs")["data"]["attributes"]["developerLogUrl"]
    log = json.loads(request(url))
    for issue in log.get("issues") or []:
        print(f"notarize: {issue.get('severity')}: {issue.get('message')}")
    if status != "Accepted":
        sys.exit(f"notarize: {log.get('statusSummary')}")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        text = e.read(2000).decode(errors="replace")
        sys.exit(f"notarize: HTTP {e.code} from {urllib.parse.urlsplit(e.url).hostname}: {text}")
    except urllib.error.URLError as e:
        sys.exit(f"notarize: {e.reason}")
