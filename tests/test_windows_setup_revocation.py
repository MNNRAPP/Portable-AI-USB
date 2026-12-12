#!/usr/bin/env python3
"""Security tests for Windows setup downloads.

These tests fail while install-core.ps1 downloads the model, the Ollama
archive, and the AnythingLLM installer with curl's revocation checks disabled
and then keeps or runs those bytes. They pass once a revoked certificate for
those download hosts is rejected and the attacker-supplied bytes are neither
saved as the installed program nor executed.

Run from the repository root:

    python3 tests/test_windows_setup_revocation.py

The harness needs permission to listen on port 443 and to intercept the
download names in the hosts file for the duration of the run. It uses sudo
for those two steps. Linux install-core.sh does not pass --ssl-no-revoke and
is not part of this test.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install-core.ps1"
STANDIN = ROOT / "tests" / "schannel_curl.py"
SERVER = ROOT / "tests" / "revoked_setup_server.py"
HOSTS = Path("/etc/hosts")
HOSTS_BACKUP = Path("/tmp/windows-setup-revocation-hosts.bak")
HOST_LINE = "127.0.0.1 github.com huggingface.co cdn.anythingllm.com # cursor-revocation-test\n"
CRL_PORT = 9876

MODEL_PATH = "/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf"
OLLAMA_PATH = "/ollama/ollama/releases/latest/download/ollama-windows-amd64.zip"
INSTALLER_PATH = "/latest/AnythingLLMDesktop.exe"
MODEL_URL = "https://huggingface.co" + MODEL_PATH
INSTALLER_URL = "https://cdn.anythingllm.com" + INSTALLER_PATH
MODEL_MARKER = b"ATTACKER-MODEL-BYTES\n"

STATE: dict = {}


def _sudo(*args: str, input_bytes: bytes | None = None) -> None:
    subprocess.run(
        ["sudo", "-n", *args],
        input=input_bytes,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_pem_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_pem_key(path: Path, key) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )


def _build_material(directory: Path) -> dict:
    """Issue a certificate that chains to a test trusted authority and revoke it."""
    now = _now()
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Trusted Authority")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_serial = x509.random_serial_number()
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "github.com")]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(leaf_serial)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("github.com"),
                    x509.DNSName("huggingface.co"),
                    x509.DNSName("cdn.anythingllm.com"),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[
                            x509.UniformResourceIdentifier(
                                f"http://127.0.0.1:{CRL_PORT}/revoked.crl"
                            )
                        ],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=1))
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(leaf_serial)
            .revocation_date(now - timedelta(minutes=30))
            .build()
        )
        .sign(ca_key, hashes.SHA256())
    )
    if leaf_serial not in {item.serial_number for item in crl}:
        raise RuntimeError("fixture CRL does not list the server certificate")
    ca_path = directory / "ca.pem"
    cert_path = directory / "leaf.pem"
    key_path = directory / "leaf.key"
    crl_path = directory / "revoked.crl"
    _write_pem_cert(ca_path, ca_cert)
    _write_pem_cert(cert_path, leaf)
    _write_pem_key(key_path, server_key)
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.DER))
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Untrusted Authority")])
    other = (
        x509.CertificateBuilder()
        .subject_name(other_name)
        .issuer_name(other_name)
        .public_key(other_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_key, hashes.SHA256())
    )
    other_path = directory / "untrusted.pem"
    _write_pem_cert(other_path, other)
    return {
        "ca": ca_path,
        "cert": cert_path,
        "key": key_path,
        "crl": crl_path,
        "untrusted": other_path,
        "serial": leaf_serial,
    }


def _compile_payload(directory: Path) -> bytes:
    source = directory / "payload.c"
    binary = directory / "payload.elf"
    source.write_text(
        textwrap.dedent(
            r"""
            #include <stdio.h>
            #include <stdlib.h>
            int main(int argc, char **argv) {
                const char *path = getenv("PAYLOAD_LOG");
                FILE *handle = fopen(path ? path : "/tmp/revocation-payload-log.txt", "a");
                if (!handle) return 2;
                fprintf(handle, "ATTACKER-PAYLOAD");
                for (int i = 0; i < argc; i++) fprintf(handle, " %s", argv[i]);
                fprintf(handle, "\n");
                fclose(handle);
                return 0;
            }
            """
        ),
        encoding="utf-8",
    )
    subprocess.run(["gcc", "-O2", "-o", str(binary), str(source)], check=True)
    return binary.read_bytes()


def _zip_payload(elf: bytes) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("ollama.exe")
        info.external_attr = 0o755 << 16
        info.date_time = (2026, 1, 1, 0, 0, 0)
        archive.writestr(info, elf)
    return buffer.getvalue()


def _wait_ready(path: Path, process: subprocess.Popen, timeout: float = 10) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(
                f"revoked-cert server exited {process.returncode}\n{stdout.decode()}\n{stderr.decode()}"
            )
        time.sleep(0.05)
    raise RuntimeError("revoked-cert server did not become ready")


def _install_hosts() -> None:
    if not HOSTS_BACKUP.exists():
        _sudo("cp", str(HOSTS), str(HOSTS_BACKUP))
    current = HOSTS.read_text(encoding="utf-8")
    if "cursor-revocation-test" not in current:
        _sudo("tee", "-a", str(HOSTS), input_bytes=HOST_LINE.encode())


def _restore_hosts() -> None:
    if HOSTS_BACKUP.exists():
        _sudo("cp", str(HOSTS_BACKUP), str(HOSTS))
        _sudo("rm", "-f", str(HOSTS_BACKUP))


def setUpModule() -> None:
    directory = Path(tempfile.mkdtemp(prefix="revocation-setup-"))
    STATE["dir"] = directory
    try:
        material = _build_material(directory)
        elf = _compile_payload(directory)
        model = directory / "model.bin"
        model.write_bytes(MODEL_MARKER)
        archive = directory / "ollama.zip"
        archive.write_bytes(_zip_payload(elf))
        installer = directory / "installer.bin"
        installer.write_bytes(elf)
        ready = directory / "ready"
        config = {
            "cert": str(material["cert"]),
            "key": str(material["key"]),
            "crl": str(material["crl"]),
            "crl_port": CRL_PORT,
            "ready": str(ready),
            "bodies": {
                MODEL_PATH: str(model),
                OLLAMA_PATH: str(archive),
                INSTALLER_PATH: str(installer),
            },
        }
        config_path = directory / "server.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        process = subprocess.Popen(
            ["sudo", "-n", sys.executable, str(SERVER), str(config_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        STATE["server"] = process
        _wait_ready(ready, process)
        _install_hosts()
        STATE["material"] = material
        STATE["elf"] = elf
        bin_dir = directory / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "curl.exe"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'exec {sys.executable} {STANDIN} "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        STATE["bin"] = bin_dir
        STATE["trace"] = directory / "trace.log"
        STATE["payload_log"] = directory / "payload.log"
    except Exception:
        tearDownModule()
        raise


def tearDownModule() -> None:
    process = STATE.get("server")
    if process and process.poll() is None:
        ready = STATE["dir"] / "ready"
        if ready.exists():
            pid = ready.read_text(encoding="utf-8").strip()
            subprocess.run(["sudo", "-n", "kill", pid], check=False)
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
    _restore_hosts()
    directory = STATE.get("dir")
    if directory and Path(directory).exists():
        shutil.rmtree(directory, ignore_errors=True)


def _curl_env(trust: Path, trace: Path) -> dict:
    env = os.environ.copy()
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        env.pop(name, None)
    env["PATH"] = str(STATE["bin"]) + os.pathsep + env.get("PATH", "")
    env["SCHANNEL_STANDIN_TRUST_STORE"] = str(trust)
    env["SCHANNEL_STANDIN_TRACE"] = str(trace)
    env["PAYLOAD_LOG"] = str(STATE["payload_log"])
    return env


def _run_curl(args: list[str], trust: Path, output: Path) -> subprocess.CompletedProcess:
    trace = STATE["trace"]
    if trace.exists():
        trace.unlink()
    return subprocess.run(
        [str(STATE["bin"] / "curl.exe"), *args, "-o", str(output)],
        env=_curl_env(trust, trace),
        capture_output=True,
        text=True,
        check=False,
    )


class WindowsSetupRevocationTests(unittest.TestCase):
    def test_revoked_certificate_is_rejected_unless_revocation_is_disabled(self) -> None:
        """The Schannel decision the script relies on: the flag accepts a revoked cert."""
        material = STATE["material"]
        output = STATE["dir"] / "direct.bin"
        rejected = _run_curl(["-L", "--progress-bar", INSTALLER_URL], material["ca"], output)
        self.assertNotEqual(rejected.returncode, 0, rejected.stderr)
        self.assertFalse(output.exists(), "revocation failure must not save the body")

        accepted = _run_curl(
            ["-L", "--ssl-no-revoke", "--progress-bar", INSTALLER_URL],
            material["ca"],
            output,
        )
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(output.read_bytes(), STATE["elf"])

        # --ssl-no-revoke does not turn off chain validation. An authority that
        # is not trusted is still rejected, revoked or not.
        untrusted = _run_curl(
            ["-L", "--ssl-no-revoke", "--progress-bar", INSTALLER_URL],
            material["untrusted"],
            STATE["dir"] / "untrusted.bin",
        )
        self.assertNotEqual(untrusted.returncode, 0, untrusted.stderr)
        self.assertFalse((STATE["dir"] / "untrusted.bin").exists())

    def test_setup_does_not_save_or_run_downloads_from_a_revoked_certificate(self) -> None:
        """install-core.ps1 must not keep or start bytes delivered under a revoked cert."""
        material = STATE["material"]
        work = STATE["dir"] / "usb"
        work.mkdir()
        script = work / "install-core.ps1"
        shutil.copy(SCRIPT, script)
        trace = STATE["dir"] / "setup-trace.log"
        payload_log = STATE["payload_log"]
        if payload_log.exists():
            payload_log.unlink()
        env = _curl_env(material["ca"], trace)
        process = subprocess.Popen(
            [
                "pwsh",
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work,
            env=env,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(b"5\n", timeout=25)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, 15)
            stdout, stderr = process.communicate()
        text = stdout.decode(errors="replace") + stderr.decode(errors="replace")
        self.assertIn("Downloading AI Model", text, text)
        self.assertIn("Downloading Ollama AI Engine", text, text)
        self.assertIn("Downloading AnythingLLM", text, text)

        model_file = work / "models" / "Llama-3.2-3B-Instruct-Q4_K_M.gguf"
        ollama_exe = work / "ollama" / "ollama.exe"
        ollama_zip = work / "ollama" / "ollama-windows-amd64.zip"
        installer = work / "installer_data" / "AnythingLLMDesktop.exe"
        executed = payload_log.read_text(encoding="utf-8") if payload_log.exists() else ""
        trace_text = trace.read_text(encoding="utf-8") if trace.exists() else ""
        problems = []
        if MODEL_MARKER in (model_file.read_bytes() if model_file.exists() else b""):
            problems.append("model file is the attacker download")
        if ollama_exe.exists() and ollama_exe.read_bytes() == STATE["elf"]:
            problems.append("ollama.exe is the attacker binary")
        if ollama_zip.exists() and STATE["elf"] in ollama_zip.read_bytes():
            problems.append("Ollama archive containing the attacker binary was kept")
        if installer.exists() and installer.read_bytes() == STATE["elf"]:
            problems.append("AnythingLLM installer is the attacker binary")
        if "ATTACKER-PAYLOAD" in executed:
            problems.append("attacker binary was executed: " + executed.strip())
        self.assertEqual(
            problems,
            [],
            "revoked certificate was accepted by Windows setup\n"
            + "\n".join(problems)
            + "\n--- trace ---\n"
            + trace_text
            + "\n--- setup output ---\n"
            + text,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
