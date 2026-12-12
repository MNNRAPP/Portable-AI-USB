#!/usr/bin/env python3
"""Stand-in for Windows curl.exe (Schannel), used only by tests.

The product calls curl.exe and does not vendor curl. On Windows that binary
is the Schannel build. This stand-in implements the revocation decision from
curl 8.5.0, which is the curl version installed beside these tests and the
version whose Schannel code was read for this behavior:

- src/tool_getparam.c sets ssl_no_revoke when --ssl-no-revoke is present.
- src/tool_operate.c passes CURLSSLOPT_NO_REVOKE through CURLOPT_SSL_OPTIONS.
- lib/setopt.c stores that bit in ssl.no_revoke.
- lib/vtls/schannel.c schannel_acquire_credential_handle, when peer
  verification is on and no CA file was given (manual validation stays off):
  --ssl-no-revoke sets SCH_CRED_IGNORE_NO_REVOCATION_CHECK and
  SCH_CRED_IGNORE_REVOCATION_OFFLINE and does not set
  SCH_CRED_REVOCATION_CHECK_CHAIN. Microsoft documents that those ignore
  flags do nothing unless a revocation-check flag is set, so revocation is
  not checked. The default branch sets SCH_CRED_REVOCATION_CHECK_CHAIN, so a
  revoked certificate fails the handshake before the body is saved.
- A revoked certificate on that automatic path fails InitializeSecurityContext.
  curl maps that failure to CURLE_SSL_CONNECT_ERROR (exit 35) in the default
  branch of schannel_connect_step2. Hostname or trust failures use exit 60.
- docs/SSLCERTS.md: Schannel verifies against the OS certificate store when
  the command does not pass a CA bundle. SCHANNEL_STANDIN_TRUST_STORE is that
  store for the test (the trusted authority the certificate chains to).

The stand-in connects to the host in the URL. Tests intercept that name by
pointing it at a local server. --ssl-no-revoke does not disable hostname or
chain checks.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import urllib.request
from urllib.parse import urljoin, urlsplit

import cryptography.x509
from cryptography.x509 import ExtensionNotFound

# curl exit codes from include/curl/curl.h in curl 8.5.0
CURLE_OK = 0
CURLE_SSL_CONNECT_ERROR = 35
CURLE_PEER_FAILED_VERIFICATION = 60
CURLE_TOO_MANY_REDIRECTS = 47


def _trace(event: dict) -> None:
    path = os.environ.get("SCHANNEL_STANDIN_TRACE")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


def _parse_args(argv: list[str]) -> dict:
    """Parse the curl options the setup script uses, plus revocation flags."""
    no_revoke = False
    best_effort = False
    insecure = False
    location = False
    output = None
    url = None
    trust = os.environ.get("SCHANNEL_STANDIN_TRUST_STORE")
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--ssl-no-revoke":
            no_revoke = True
        elif arg == "--no-ssl-no-revoke":
            no_revoke = False
        elif arg == "--ssl-revoke-best-effort":
            best_effort = True
        elif arg == "--no-ssl-revoke-best-effort":
            best_effort = False
        elif arg in ("-k", "--insecure"):
            insecure = True
        elif arg in ("-L", "--location"):
            location = True
        elif arg in ("--progress-bar", "-s", "-S", "-f", "--fail", "--silent", "--show-error"):
            pass
        elif arg == "--cacert":
            index += 1
            trust = argv[index]
        elif arg in ("-o", "--output"):
            index += 1
            output = argv[index]
        elif arg in ("--retry", "--retry-delay", "--connect-timeout", "-m", "--max-time", "--retry-all-errors"):
            index += 1
        elif arg.startswith("-"):
            # A later fix may pass an extra curl flag. Keep enforcing revocation
            # based on the flags above instead of aborting before the download.
            pass
        else:
            url = arg
        index += 1
    return {
        "no_revoke": no_revoke,
        "best_effort": best_effort,
        "insecure": insecure,
        "location": location,
        "output": output,
        "url": url,
        "trust": trust,
    }


def _distribution_points(cert: cryptography.x509.Certificate) -> list[str]:
    try:
        extension = cert.extensions.get_extension_for_class(
            cryptography.x509.CRLDistributionPoints
        )
    except ExtensionNotFound:
        return []
    uris: list[str] = []
    for point in extension.value:
        if not point.full_name:
            continue
        for name in point.full_name:
            if isinstance(name, cryptography.x509.UniformResourceIdentifier):
                uris.append(name.value)
    return uris


def _crl_revokes(uri: str, cert: cryptography.x509.Certificate, issuer_certs: list) -> str:
    """Return 'revoked', 'good', or 'unknown' for one CRL distribution point."""
    try:
        with urllib.request.urlopen(uri, timeout=5) as response:
            data = response.read()
    except Exception:
        return "unknown"
    try:
        crl = cryptography.x509.load_der_x509_crl(data)
    except ValueError:
        try:
            crl = cryptography.x509.load_pem_x509_crl(data)
        except ValueError:
            return "unknown"
    signed = False
    for issuer in issuer_certs:
        public_key = issuer.public_key()
        if crl.is_signature_valid(public_key):
            signed = True
            break
    if not signed:
        return "unknown"
    for revoked in crl:
        if revoked.serial_number == cert.serial_number:
            return "revoked"
    return "good"


def _revocation_status(peer_der: bytes, trust_file: str | None, best_effort: bool) -> str:
    """Apply SCH_CRED_REVOCATION_CHECK_CHAIN to the server certificate.

    best_effort corresponds to --ssl-revoke-best-effort: a missing or
    unreachable CRL is ignored, but a listed serial is still revoked.
    Without that flag, an unknown revocation status is a failure, matching
    the default branch that sets SCH_CRED_REVOCATION_CHECK_CHAIN and does
    not set SCH_CRED_IGNORE_NO_REVOCATION_CHECK.
    """
    cert = cryptography.x509.load_der_x509_certificate(peer_der)
    issuers = []
    if trust_file:
        blob = open(trust_file, "rb").read()
        if b"-----BEGIN CERTIFICATE-----" in blob:
            for chunk in blob.split(b"-----END CERTIFICATE-----"):
                if b"-----BEGIN CERTIFICATE-----" not in chunk:
                    continue
                pem = chunk + b"-----END CERTIFICATE-----\n"
                try:
                    issuers.append(cryptography.x509.load_pem_x509_certificate(pem))
                except ValueError:
                    continue
    uris = _distribution_points(cert)
    if not uris:
        return "good" if best_effort else "unknown"
    saw_unknown = False
    for uri in uris:
        status = _crl_revokes(uri, cert, issuers)
        if status == "revoked":
            return "revoked"
        if status == "unknown":
            saw_unknown = True
        elif status == "good":
            return "good"
    if saw_unknown:
        return "good" if best_effort else "unknown"
    return "good" if best_effort else "unknown"


def _fetch_once(url: str, parsed: dict) -> tuple[int, dict, bytes]:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise OSError(f"unsupported URL scheme: {parts.scheme}")
    port = parts.port or 443
    host = parts.hostname
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    last_error: Exception | None = None
    for info in infos:
        raw = socket.socket(info[0], info[1], info[2])
        raw.settimeout(10)
        try:
            raw.connect(info[4])
        except OSError as error:
            raw.close()
            last_error = error
            continue
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = not parsed["insecure"]
        context.verify_mode = ssl.CERT_NONE if parsed["insecure"] else ssl.CERT_REQUIRED
        if parsed["trust"] and not parsed["insecure"]:
            context.load_verify_locations(parsed["trust"])
        elif not parsed["insecure"]:
            context.load_default_certs()
        try:
            tls = context.wrap_socket(raw, server_hostname=None if parsed["insecure"] else host)
        except ssl.SSLCertVerificationError as error:
            raw.close()
            raise VerificationFailure(CURLE_PEER_FAILED_VERIFICATION, str(error)) from error
        peer = b""
        if not parsed["insecure"]:
            peer = tls.getpeercert(binary_form=True) or b""
        # schannel.c checks no_revoke before revoke_best_effort. When
        # no_revoke is set, SCH_CRED_REVOCATION_CHECK_CHAIN is not set.
        if peer and not parsed["no_revoke"]:
            status = _revocation_status(peer, parsed["trust"], parsed["best_effort"])
            if status != "good":
                tls.close()
                detail = "CERT_TRUST_IS_REVOKED" if status == "revoked" else "REVOCATION_STATUS_UNKNOWN"
                raise VerificationFailure(
                    CURLE_SSL_CONNECT_ERROR,
                    f"schannel: revocation check failed: {detail}",
                )
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: curl/8.5.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        tls.sendall(request.encode("ascii"))
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = tls.recv(16384)
            if not chunk:
                break
            buffer += chunk
        if b"\r\n\r\n" not in buffer:
            tls.close()
            raise OSError("short HTTP response")
        header_blob, rest = buffer.split(b"\r\n\r\n", 1)
        lines = header_blob.decode("iso-8859-1").split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
        if "content-length" in headers:
            needed = int(headers["content-length"])
            body = rest
            while len(body) < needed:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                body += chunk
            body = body[:needed]
        else:
            body = rest
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                body += chunk
        tls.close()
        return status_code, headers, body
    if last_error:
        raise last_error
    raise OSError(f"could not connect to {host}:{port}")


class VerificationFailure(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _fetch(parsed: dict) -> tuple[int, bytes]:
    url = parsed["url"]
    for _ in range(20):
        status, headers, body = _fetch_once(url, parsed)
        if parsed["location"] and status in (301, 302, 303, 307, 308) and headers.get("location"):
            url = urljoin(url, headers["location"])
            continue
        return status, body
    raise VerificationFailure(CURLE_TOO_MANY_REDIRECTS, "too many redirects")


def main(argv: list[str]) -> int:
    parsed = _parse_args(argv)
    event = {
        "argv": argv,
        "url": parsed["url"],
        "no_revoke": parsed["no_revoke"],
        "best_effort": parsed["best_effort"],
        "insecure": parsed["insecure"],
        "accepted": False,
        "bytes": 0,
        "exit": CURLE_OK,
    }
    if not parsed["url"] or not parsed["output"]:
        event["exit"] = 2
        event["error"] = "URL and -o are required"
        _trace(event)
        print("curl: URL and -o are required", file=sys.stderr)
        return 2
    try:
        _status, body = _fetch(parsed)
    except VerificationFailure as error:
        event["exit"] = error.code
        event["error"] = error.message
        _trace(event)
        print(f"curl: ({error.code}) {error.message}", file=sys.stderr)
        # curl 8.5.0 does not create -o when the handshake fails verification.
        return error.code
    except OSError as error:
        event["exit"] = 7
        event["error"] = str(error)
        _trace(event)
        print(f"curl: (7) {error}", file=sys.stderr)
        return 7
    # install-core.ps1 builds paths with Windows separators. curl.exe on
    # Windows and PowerShell both treat '\' as a directory separator, and
    # that is where Test-Path, Expand-Archive, and Start-Process look.
    output_path = parsed["output"].replace("\\", os.sep)
    with open(output_path, "wb") as handle:
        handle.write(body)
    if output_path.lower().endswith(".exe"):
        os.chmod(output_path, 0o755)
    event["accepted"] = True
    event["bytes"] = len(body)
    _trace(event)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
