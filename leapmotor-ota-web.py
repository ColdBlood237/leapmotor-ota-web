#!/usr/bin/env python3
"""Leapmotor OTA downloader: a small web app that runs on your own computer.

Same job as fetch-leapmotor-ota.py, with a browser page instead of prompts:
log in with the car's OWNER account, see which update the cloud offers for each
car, and download its packages. It sends no command to the car, does not start
or report an installation, and changes no setting.

Every browser that logs in gets its own session, so several people can use it at
once. Downloads are always saved on this computer (in --out) and each person can
also save the files to their own device from the page.

With --share the app is also published on the internet through Tailscale Funnel
(https://<this-machine>.<tailnet>.ts.net/), so someone else can use it with just
a link. Anyone with that link can open the page; they still need a Leapmotor
owner account to see anything. "Open folder" works only on this computer.

Requirements
    Python 3.12 or newer, then:
        python -m pip install "leapmotor-api>=0.6.0"
    For --share: Tailscale installed and logged in, with Funnel allowed.

Usage
    python leapmotor-ota-web.py                    # local only: http://127.0.0.1:8765
    python leapmotor-ota-web.py --share            # also a public https link
    python leapmotor-ota-web.py --out D:\\ota --port 9000 --no-browser

Output (one folder per car, named <model>_<installed>-to-<offered>_<last 4 of VIN>)
    update-info.json   the cloud's answer: versions, packages, hashes, release notes
    manifest.json      the downloaded files with their size and hashes
    *.encrypt          the packages as served (they are encrypted)
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CERT_ZIP_URL = "https://github.com/markoceri/leapmotor-certs/archive/refs/tags/v1.0.0.zip"
CERT_SHA256 = {
    "app.crt": "b6d118418d27c9c1fba5e8c787ddf5a463acc989b2152176d76d033e7ae09420",
    "app.key": "8fda223d90b53369f3b57d0f5968c2c07ccbe92863aba97dc675e67e7a056bac",
}
SESSION_IDLE = 3 * 3600  # seconds without a request before a session is dropped
MAX_SESSIONS = 20
COOKIE = "ota_sid"


def die(msg: str, code: int = 1) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


if sys.version_info < (3, 12):
    die(f"Python 3.12 or newer is needed (this is {sys.version.split()[0]})")

try:
    import leapmotor_api
    from leapmotor_api import LeapmotorApiClient
except ImportError:
    die('the leapmotor-api package is missing: run  python -m pip install "leapmotor-api>=0.6.0"')

if not hasattr(LeapmotorApiClient, "download_software_package"):
    die(
        f"leapmotor-api {getattr(leapmotor_api, '__version__', '?')} is too old: "
        'run  python -m pip install -U "leapmotor-api>=0.6.0"'
    )


def log(msg: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


# --------------------------------------------------------------------------- helpers


def fetch_certs(workdir: Path) -> tuple[Path, Path]:
    """Download the app certificate bundle and verify it against known hashes."""
    log("fetching the app client certificate from GitHub ...")
    req = urllib.request.Request(CERT_ZIP_URL, headers={"User-Agent": "python-urllib"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    paths = {}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in zf.namelist():
            base = name.rsplit("/", 1)[-1]
            if base in CERT_SHA256:
                blob = zf.read(name)
                if hashlib.sha256(blob).hexdigest() != CERT_SHA256[base]:
                    raise RuntimeError(f"{base} from {CERT_ZIP_URL} does not match the expected hash; not using it")
                p = workdir / base
                p.write_bytes(blob)
                p.chmod(0o600)
                paths[base] = p
    if set(paths) != set(CERT_SHA256):
        raise RuntimeError(f"the certificate archive does not contain {sorted(CERT_SHA256)}")
    return paths["app.crt"], paths["app.key"]


def hashes(path: Path) -> tuple[str, str]:
    md5, sha = hashlib.md5(), hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk)
            sha.update(chunk)
    return md5.hexdigest(), sha.hexdigest()


def safe(text: object) -> str:
    keep = "".join(c if c.isalnum() or c in ".-" else "_" for c in str(text or "unknown"))
    return keep.strip("._") or "unknown"


def private_tempdir(port: int) -> Path:
    """Send every temporary file of this run to one folder, emptied at each start.

    leapmotor-api keeps the certificate and private key of each logged-in account in
    temporary files. They are removed on logout and Ctrl+C, but not when the app is
    killed or its window is closed, so the next start removes what was left. Call this
    only while holding the port: no other running copy can then be using the folder.
    """
    folder = Path(tempfile.gettempdir()) / f"leapmotor-ota-web-{port}"
    try:
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(mode=0o700)
    except OSError as exc:
        die(f"cannot clean the temporary folder {folder}: {exc}")
    tempfile.tempdir = str(folder)  # used by leapmotor-api too
    return folder


def open_folder(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


# --------------------------------------------------------------------------- Tailscale Funnel


def tailscale_exe() -> str:
    exe = shutil.which("tailscale")
    if not exe and sys.platform == "win32":
        cand = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe"
        exe = str(cand) if cand.exists() else None
    if not exe:
        die("--share needs Tailscale, and the tailscale command was not found")
    return exe


def ts_json(exe: str, *args: str) -> dict:
    out = subprocess.run([exe, *args, "--json"], capture_output=True, text=True, timeout=20)
    if out.returncode != 0:
        die(f"tailscale {' '.join(args)} failed: {(out.stderr or out.stdout).strip()}")
    return json.loads(out.stdout or "{}")


def funnel_on(port: int) -> tuple[str, str]:
    """Publish 127.0.0.1:<port> at https://<machine>.ts.net/ ; returns (exe, host)."""
    exe = tailscale_exe()
    status = ts_json(exe, "status")
    if status.get("BackendState") != "Running":
        die("Tailscale is not connected: open Tailscale and log in, then try again")
    host = (status.get("Self", {}).get("DNSName") or "").rstrip(".")
    if not host:
        die("Tailscale reports no DNS name for this machine (is MagicDNS on?)")
    serve = ts_json(exe, "serve", "status")
    web = (serve.get("Web") or {}).get(f"{host}:443") or {}
    # A run that was closed without Ctrl+C leaves its own link on: reuse that one,
    # but never replace anything else.
    leftover = web.get("Handlers") == {"/": {"Proxy": f"http://127.0.0.1:{port}"}}
    if not leftover and (web or "443" in (serve.get("TCP") or {})):
        die(f"Tailscale already serves something on https://{host}/ (port 443); not replacing it")
    # If Funnel is not enabled for the tailnet yet, the command prints a link to enable it
    # and waits until that is done; show its output and wait with it (up to 10 minutes).
    proc = subprocess.Popen(
        [exe, "funnel", "--bg", "--https=443", f"http://127.0.0.1:{port}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    lines: list[str] = []

    def pump() -> None:
        for line in proc.stdout:  # type: ignore[union-attr]
            lines.append(line.rstrip())
            if line.strip():
                print(f"  tailscale: {line.strip()}", flush=True)

    threading.Thread(target=pump, daemon=True).start()
    try:
        code = proc.wait(timeout=600)
    except subprocess.TimeoutExpired:
        proc.kill()
        die("Funnel was not enabled within 10 minutes; start the app again once it is")
    if code != 0:
        die(f"tailscale funnel failed: {' '.join(lines).strip()}")
    return exe, host


def funnel_off(exe: str) -> None:
    subprocess.run([exe, "funnel", "--https=443", "off"], capture_output=True, timeout=20)


# --------------------------------------------------------------------------- sessions


class Session:
    def __init__(self, sid: str, local: bool) -> None:
        self.id = sid
        self.local = local
        self.lock = threading.Lock()  # guards client / cars
        self.cloud = threading.Lock()  # one conversation with the cloud at a time
        self.client: LeapmotorApiClient | None = None
        self.cars: list[dict] = []
        self.last_seen = time.monotonic()

    def busy(self) -> bool:
        return any(c["job"]["state"] in ("queued", "running") for c in self.cars)

    def close(self) -> None:
        if self.client:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001
                pass
        self.client, self.cars = None, []


class App:
    def __init__(self, out_root: Path, cert: Path | None, key: Path | None) -> None:
        self.out_root = out_root
        self.cert, self.key = cert, key
        self._tmp: tempfile.TemporaryDirectory | None = None
        self.cert_lock = threading.Lock()
        self.lock = threading.Lock()  # guards self.sessions
        self.sessions: dict[str, Session] = {}

    # -- certificates (shared by every session)
    def _certs(self) -> tuple[Path, Path]:
        with self.cert_lock:
            if not (self.cert and self.key):
                self._tmp = tempfile.TemporaryDirectory()
                self.cert, self.key = fetch_certs(Path(self._tmp.name))
            return self.cert, self.key

    # -- session bookkeeping
    def get_session(self, sid: str | None) -> Session | None:
        now = time.monotonic()
        with self.lock:
            for k, s in list(self.sessions.items()):
                if now - s.last_seen > SESSION_IDLE and not s.busy():
                    s.close()
                    del self.sessions[k]
            s = self.sessions.get(sid or "")
            if s:
                s.last_seen = now
            return s

    def new_session(self, local: bool) -> Session:
        with self.lock:
            if len(self.sessions) >= MAX_SESSIONS:
                raise ValueError("too many people are using this right now; try again later")
            s = Session(secrets.token_urlsafe(24), local)
            self.sessions[s.id] = s
            return s

    def drop_session(self, s: Session) -> None:
        with s.lock:
            if s.busy():
                raise ValueError("a download is running; wait for it to finish")
            s.close()
        with self.lock:
            self.sessions.pop(s.id, None)

    # -- login: also checks every car, like the script does
    def login(self, s: Session, email: str, password: str) -> None:
        if not email or not password:
            raise ValueError("e-mail and password are required")
        with s.lock:
            if s.busy():
                raise ValueError("a download is running; wait for it to finish")
        with s.cloud:
            with s.lock:
                s.close()
            cert, key = self._certs()
            client = LeapmotorApiClient(username=email, password=password, app_cert_path=cert, app_key_path=key)
            try:
                client.login()
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ValueError(f"login failed: {exc}") from exc
            try:
                vehicles = client.get_vehicle_list()
            except Exception as exc:  # noqa: BLE001
                client.close()
                raise ValueError(f"could not list the cars: {exc}") from exc
            if not vehicles:
                client.close()
                raise ValueError("this account has no cars")
            self.out_root.mkdir(parents=True, exist_ok=True)
            cars = [self._check(client, i, v) for i, v in enumerate(vehicles)]
            with s.lock:
                s.client, s.cars = client, cars
        who = "you (this computer)" if s.local else "a visitor (public link)"
        log(f"{who} logged in: " + ", ".join(f"{c['car_type']} ...{c['tag']} -> {c['offered'] or 'up to date'}" for c in cars))

    def _check(self, client: LeapmotorApiClient, idx: int, vehicle) -> dict:
        tag = vehicle.vin[-4:]
        car = {
            "id": idx,
            "car_type": str(vehicle.car_type),
            "tag": tag,
            "shared": bool(vehicle.is_shared),
            "error": None,
            "current": None,
            "offered": None,
            "packages": [],
            "total": 0,
            "folder": None,
            "files": [],
            "job": {"state": "idle"},
            "_vehicle": vehicle,
            "_packages": [],
        }
        if vehicle.is_shared:
            return car
        try:
            info = client.get_software_info(vehicle)
        except Exception as exc:  # noqa: BLE001
            car["error"] = f"could not read the update info: {type(exc).__name__}: {exc}"
            return car

        current = info.current_version.version if info.current_version else None
        offered = info.new_version.version if info.new_version else None
        folder = self.out_root / f"{safe(vehicle.car_type)}_{safe(current)}-to-{safe(offered or 'none')}_{tag}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "update-info.json").write_text(
            json.dumps(
                {
                    "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "car_type": vehicle.car_type,
                    "vin_last4": tag,
                    "response": info.raw,
                },
                indent=1,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        packages = list(info.new_version.packages) if info.new_version and info.new_version.packages else []
        car.update(
            current=current,
            offered=offered,
            folder=str(folder.resolve()),
            files=[{"name": "update-info.json", "size": (folder / "update-info.json").stat().st_size}],
            total=sum(p.file_size or 0 for p in packages),
            packages=[
                {
                    "product": p.product,
                    "soft_version": p.soft_version,
                    "ecu_id": p.ecu_id,
                    "file_name": p.file_name,
                    "size": p.file_size or 0,
                }
                for p in packages
            ],
            _packages=packages,
        )
        return car

    # -- downloads run in a background thread; the page polls /api/state
    def start_download(self, s: Session, car_id: int) -> None:
        with s.lock:
            if not s.client or not (0 <= car_id < len(s.cars)):
                raise ValueError("unknown car; log in again")
            car = s.cars[car_id]
            if car["job"]["state"] in ("queued", "running"):
                raise ValueError("this car's download is already running")
            if not car["_packages"]:
                raise ValueError("nothing to download for this car")
            car["job"] = {"state": "queued", "index": 0, "file": None, "done": 0, "total": None, "bytes_before": 0, "results": []}
        threading.Thread(target=self._download, args=(s, car), daemon=True).start()

    def _download(self, s: Session, car: dict) -> None:
        job = car["job"]
        folder = Path(car["folder"])
        with s.cloud:
            client = s.client
            if client is None:
                job.update(state="failed", error="logged out")
                return
            job["state"] = "running"
            log(f"downloading {len(car['_packages'])} package(s) for {car['car_type']} ...{car['tag']} into {folder}")
            manifest = []
            for i, p in enumerate(car["_packages"]):
                job.update(index=i, file=p.served_file_name or p.file_name, done=0, total=p.file_size)

                def progress(done: int, total: int | None) -> None:
                    job["done"] = done
                    if total:
                        job["total"] = total

                try:
                    path = client.download_software_package(p, folder, progress=progress)
                except Exception as exc:  # noqa: BLE001 - keep going with the other packages
                    manifest.append({"product": p.product, "file_name": p.file_name, "error": str(exc)})
                    job["results"].append({"file": p.file_name, "ok": False, "error": str(exc)})
                else:
                    job["file"] = f"{path.name} (checking hashes)"
                    md5, sha = hashes(path)
                    size = path.stat().st_size
                    manifest.append(
                        {
                            "product": p.product,
                            "ecu_id": p.ecu_id,
                            "soft_version": p.soft_version,
                            "soft_number": p.soft_number,
                            "hardware": p.hardware,
                            "file": path.name,
                            "size": size,
                            "declared_size": p.file_size,
                            "md5": md5,
                            "sha256": sha,
                            "declared_md5": p.md5,
                            "declared_sha256": p.sha256,
                        }
                    )
                    mismatch = (p.md5 and p.md5.lower() != md5) or (p.sha256 and p.sha256.lower() != sha)
                    job["results"].append(
                        {"file": path.name, "ok": True, "warning": "hash differs from the declared one" if mismatch else None}
                    )
                    self._add_file(s, car, path.name, size)
                job["bytes_before"] += p.file_size or 0
            mpath = folder / "manifest.json"
            mpath.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
            self._add_file(s, car, mpath.name, mpath.stat().st_size)
            ok = sum(1 for r in job["results"] if r["ok"])
            job.update(state="done" if ok == len(car["_packages"]) else "failed", file=None, ok=ok)
            log(f"{car['car_type']} ...{car['tag']}: {ok}/{len(car['_packages'])} package(s) downloaded")

    @staticmethod
    def _add_file(s: Session, car: dict, name: str, size: int) -> None:
        with s.lock:
            files = [f for f in car["files"] if f["name"] != name]
            files.append({"name": name, "size": size})
            car["files"] = files

    def file_path(self, s: Session, car_id: int, name: str) -> Path:
        """Only files this session's own cars produced can be fetched."""
        with s.lock:
            if not (0 <= car_id < len(s.cars)):
                raise ValueError("unknown car")
            car = s.cars[car_id]
            if not car["folder"] or name not in {f["name"] for f in car["files"]}:
                raise ValueError("unknown file")
            folder = Path(car["folder"]).resolve()
        path = (folder / name).resolve()
        if path.parent != folder or not path.is_file():
            raise ValueError("unknown file")
        return path

    def open_car_folder(self, s: Session, car_id: int) -> None:
        if not s.local:
            raise ValueError("the folder can only be opened on the computer running this app")
        with s.lock:
            if not (0 <= car_id < len(s.cars)) or not s.cars[car_id]["folder"]:
                raise ValueError("no folder for this car")
            folder = Path(s.cars[car_id]["folder"])
        open_folder(folder)

    def state(self, s: Session | None, local: bool) -> dict:
        if s is None:
            return {"logged_in": False, "local": local, "out": str(self.out_root.resolve()) if local else None, "cars": []}
        with s.lock:
            return {
                "logged_in": s.client is not None,
                "local": s.local,
                "out": str(self.out_root.resolve()) if s.local else None,
                "cars": [
                    {k: v for k, v in c.items() if not k.startswith("_") and (s.local or k != "folder")}
                    for c in s.cars
                ],
            }

    def shutdown(self) -> None:
        with self.lock:
            for s in self.sessions.values():
                s.close()
            self.sessions.clear()
        if self._tmp:
            self._tmp.cleanup()


# --------------------------------------------------------------------------- HTTP


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let two copies listen on the same port.
    allow_reuse_address = sys.platform != "win32"


def make_handler(app: App, token: str, port: int, public_host: str | None):
    local_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    public_hosts = {public_host, f"{public_host}:443"} if public_host else set()
    page = PAGE.replace("__TOKEN__", token).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # keep the console quiet
            pass

        # -- who is asking
        def _is_local(self) -> bool:
            # Tailscale Funnel marks the requests it forwards from the internet.
            return self.headers.get("Tailscale-Funnel-Request") is None and self.headers.get("Host") in local_hosts

        def _sid(self) -> str | None:
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE:
                    return v
            return None

        def _cookie(self, value: str, max_age: int | None = None) -> str:
            c = f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax"
            if not self._is_local():
                c += "; Secure"
            if max_age is not None:
                c += f"; Max-Age={max_age}"
            return c

        # -- responses
        def _send(self, code: int, body: bytes, ctype: str = "application/json", cookie: str | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj, cookie: str | None = None) -> None:
            self._send(code, json.dumps(obj).encode("utf-8"), cookie=cookie)

        def _allowed(self, api: bool) -> bool:
            # Host check stops DNS rebinding; the per-launch token (sent as a header, which
            # other web sites cannot add) stops them from driving this server through a browser.
            host = self.headers.get("Host")
            if host not in local_hosts and host not in public_hosts:
                self._json(403, {"error": "bad host"})
                return False
            if api and not secrets.compare_digest(self.headers.get("X-Token", ""), token):
                self._json(403, {"error": "the app was restarted: reload the page"})
                return False
            return True

        def _send_file(self, path: Path) -> None:
            size = path.stat().st_size
            quoted = urllib.parse.quote(path.name)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f"attachment; filename=\"{safe(path.name)}\"; filename*=UTF-8''{quoted}")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with path.open("rb") as f:
                shutil.copyfileobj(f, self.wfile, 1 << 20)

        # -- routes
        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            if url.path in ("/", "/index.html"):
                if self._allowed(api=False):
                    self._send(200, page, "text/html; charset=utf-8")
            elif url.path == "/api/state":
                if self._allowed(api=True):
                    self._json(200, app.state(app.get_session(self._sid()), self._is_local()))
            elif url.path == "/file":
                if not self._allowed(api=False):
                    return
                s = app.get_session(self._sid())
                q = urllib.parse.parse_qs(url.query)
                try:
                    if not s:
                        raise ValueError("your session has ended; log in again")
                    path = app.file_path(s, int(q["car"][0]), q["name"][0])
                except (ValueError, KeyError, IndexError) as exc:
                    self._send(404, f"Not available: {exc}".encode(), "text/plain; charset=utf-8")
                    return
                try:
                    self._send_file(path)
                except (ConnectionError, OSError):
                    pass  # the browser cancelled the download
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._allowed(api=True):
                return
            cookie = None
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 64 * 1024:
                    raise ValueError("request too large")
                body = json.loads(self.rfile.read(length) or b"{}") if length else {}
                s = app.get_session(self._sid())
                match self.path:
                    case "/api/login":
                        if s is None:
                            s = app.new_session(self._is_local())
                            cookie = self._cookie(s.id)
                        app.login(s, str(body.get("email", "")).strip(), str(body.get("password", "")))
                    case "/api/download" | "/api/open" | "/api/logout" if s is None:
                        raise ValueError("your session has ended; log in again")
                    case "/api/download":
                        app.start_download(s, int(body["id"]))
                    case "/api/open":
                        app.open_car_folder(s, int(body["id"]))
                    case "/api/logout":
                        app.drop_session(s)
                        s, cookie = None, self._cookie("", 0)
                    case _:
                        self._json(404, {"error": "not found"})
                        return
            except (ValueError, KeyError, RuntimeError, OSError) as exc:
                self._json(400, {"error": str(exc)}, cookie)
                return
            except Exception as exc:  # noqa: BLE001
                self._json(500, {"error": f"{type(exc).__name__}: {exc}"}, cookie)
                return
            self._json(200, app.state(s, self._is_local()), cookie)

    return Handler


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Leapmotor OTA downloader</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#17191c;--muted:#5d6874;--line:#e2e5e9;--accent:#1f5fd6;--accent-fg:#fff;--ok:#16794a;--bad:#b42323;--warn:#9a6400;--track:#e8ebef}
@media (prefers-color-scheme:dark){:root{--bg:#0f1215;--card:#181c21;--fg:#e7eaee;--muted:#98a3af;--line:#2a3038;--accent:#5b93f5;--accent-fg:#0b0d10;--ok:#46c487;--bad:#f07070;--warn:#e0a83a;--track:#262c33}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:0 auto;padding:40px 20px 80px}
h1{font-size:24px;margin:0 0 4px;letter-spacing:-.01em}
h2{font-size:18px;margin:0}
h3{font-size:14px;margin:18px 0 6px}
.muted{color:var(--muted)}
.small{font-size:13px}
header{margin-bottom:28px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:16px}
form{display:grid;gap:14px;max-width:420px}
label{display:grid;gap:6px;font-weight:600;font-size:14px}
input{font:inherit;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
input:focus{outline:2px solid var(--accent);outline-offset:1px}
button,a.btn{font:inherit;font-weight:600;padding:10px 16px;border-radius:8px;border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);cursor:pointer;text-decoration:none;display:inline-block}
button.ghost,a.btn.ghost{background:transparent;color:var(--fg);border-color:var(--line)}
a.btn.small{padding:5px 12px;font-size:13px}
button:disabled{opacity:.55;cursor:default}
.msg{margin:0;min-height:1.5em}
.msg.err,.err{color:var(--bad)}
.bar{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.head{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.versions{display:flex;gap:28px;margin:14px 0;flex-wrap:wrap}
.versions div span{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.versions b{font-size:17px;font-variant-numeric:tabular-nums}
.pill{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;border:1px solid currentColor}
.pill.ok{color:var(--ok)}.pill.new{color:var(--accent)}.pill.bad{color:var(--bad)}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:6px 0 14px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-weight:600;color:var(--muted);font-size:12px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.file{word-break:break-all}
.actions{display:flex;gap:10px;flex-wrap:wrap}
.progress{margin-top:16px}
.track{height:8px;background:var(--track);border-radius:99px;overflow:hidden}
.fill{height:100%;background:var(--accent);transition:width .3s}
.progress p{margin:6px 0 0;font-size:13px;font-variant-numeric:tabular-nums}
ul.results{margin:10px 0 0;padding-left:18px;font-size:13px}
.ok{color:var(--ok)}.warn{color:var(--warn)}
code{font:12.5px ui-monospace,Consolas,monospace;word-break:break-all}
</style>
</head>
<body>
<main>
<header>
  <h1>Leapmotor OTA downloader</h1>
  <p class="muted">Downloads the software update the cloud is offering for your car. It sends nothing to the car and changes no setting.</p>
</header>

<section id="login" class="card" hidden>
  <form id="loginForm">
    <label>Leapmotor account e-mail<input name="email" type="email" required autocomplete="username"></label>
    <label>Password<input name="password" type="password" required autocomplete="current-password"></label>
    <button id="loginBtn">Log in and check for updates</button>
    <p id="loginMsg" class="msg"></p>
    <p class="muted small" style="margin:0">Use the same account as in the Leapmotor app, and the car owner's account: shared (family) accounts get no update info.
      Your password is passed to the Leapmotor cloud and not saved.</p>
  </form>
</section>

<section id="cars" hidden>
  <div class="bar">
    <span class="muted small" id="where"></span>
    <button id="logout" class="ghost">Log out</button>
  </div>
  <p id="carsMsg" class="msg err"></p>
  <div id="list"></div>
</section>
</main>

<script>
const TOKEN = "__TOKEN__";
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const mb = n => n < 1e6
  ? Math.max(1, Math.round(n / 1e3)).toLocaleString() + " KB"
  : (n / 1e6).toLocaleString(undefined, {maximumFractionDigits: 1}) + " MB";

async function api(path, body) {
  const opts = {headers: {"X-Token": TOKEN}, credentials: "same-origin"};
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const j = await r.json().catch(() => ({error: r.statusText}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

let lastJson = "", timer = null, local = false;

function jobBlock(car) {
  const j = car.job;
  if (!j || j.state === "idle") return "";
  if (j.state === "queued") return `<div class="progress"><p class="muted">Starting…</p></div>`;
  const total = car.total || 1;
  const cur = j.state === "running" ? (j.done || 0) : 0;
  const pct = j.state === "running" ? Math.min(100, ((j.bytes_before || 0) + cur) * 100 / total) : 100;
  let html = `<div class="progress"><div class="track"><div class="fill" style="width:${pct.toFixed(1)}%"></div></div>`;
  if (j.state === "running") {
    html += `<p>Package ${j.index + 1} of ${car.packages.length}: <code>${esc(j.file)}</code> — ${mb(cur)}${j.total ? " / " + mb(j.total) : ""} · ${pct.toFixed(0)}% overall</p>`;
  } else if (j.state === "done") {
    html += `<p class="ok">All ${car.packages.length} package(s) downloaded and checked.</p>`;
  } else {
    html += `<p class="err">${j.error ? esc(j.error) : `${j.ok ?? 0} of ${car.packages.length} downloaded. Click Download again to resume the rest.`}</p>`;
  }
  if (j.results && j.results.some(r => !r.ok || r.warning)) {
    html += `<ul class="results">` + j.results.filter(r => !r.ok || r.warning).map(r => r.ok
      ? `<li class="warn">${esc(r.file)} — ${esc(r.warning)}</li>`
      : `<li class="err">${esc(r.file)} — ${esc(r.error)}</li>`).join("") + `</ul>`;
  }
  return html + `</div>`;
}

function filesBlock(car) {
  if (!car.files || !car.files.length) return "";
  const running = car.job && ["running", "queued"].includes(car.job.state);
  return `<h3>Files ready to save${running ? ` <span class="muted small">(more coming)</span>` : ""}</h3>
    <div class="scroll"><table><tbody>` +
    car.files.map(f => `<tr><td class="file"><code>${esc(f.name)}</code></td><td class="num">${mb(f.size)}</td>
      <td class="num"><a class="btn small ghost" href="/file?car=${car.id}&name=${encodeURIComponent(f.name)}" download>Save to this device</a></td></tr>`).join("") +
    `</tbody></table></div>`;
}

function carCard(car) {
  let status;
  if (car.shared) status = `<span class="pill bad">Shared account</span>`;
  else if (car.error) status = `<span class="pill bad">Error</span>`;
  else if (car.offered) status = `<span class="pill new">Update available</span>`;
  else status = `<span class="pill ok">Up to date</span>`;

  let body = "";
  if (car.shared) {
    body = `<p class="muted">This account is a shared user of this car; the cloud gives update info only to the owner.</p>`;
  } else if (car.error) {
    body = `<p class="err">${esc(car.error)}</p>`;
  } else {
    body = `<div class="versions">
      <div><span>Installed</span><b>${esc(car.current || "?")}</b></div>
      <div><span>Offered</span><b>${esc(car.offered || "—")}</b></div>
      ${car.packages.length ? `<div><span>Download size</span><b>${mb(car.total)}</b></div>` : ""}
    </div>`;
    if (car.packages.length) {
      body += `<div class="scroll"><table><thead><tr><th>Product</th><th>Version</th><th>ECU</th><th>File</th><th class="num">Size</th></tr></thead><tbody>` +
        car.packages.map(p => `<tr><td>${esc(p.product)}</td><td>${esc(p.soft_version || "?")}</td><td>${esc(p.ecu_id || "?")}</td><td class="file">${esc(p.file_name)}</td><td class="num">${mb(p.size)}</td></tr>`).join("") +
        `</tbody></table></div>`;
    } else {
      body += `<p class="muted">Nothing to download: the car is up to date.</p>`;
    }
    const running = car.job && ["running", "queued"].includes(car.job.state);
    const doneAll = car.job && car.job.state === "done";
    body += `<div class="actions">` +
      (car.packages.length ? `<button data-act="download" data-id="${car.id}" ${running ? "disabled" : ""}>${running ? "Downloading…" : doneAll ? "Download again" : `Download ${car.packages.length} package(s)`}</button>` : "") +
      (local && car.folder ? `<button class="ghost" data-act="open" data-id="${car.id}">Open folder</button>` : "") +
      `</div>` + jobBlock(car) + filesBlock(car);
  }
  return `<article class="card"><div class="head"><h2>${esc(car.car_type)} <span class="muted small">VIN …${esc(car.tag)}</span></h2>${status}</div>${body}</article>`;
}

function render(st) {
  local = st.local;
  $("#login").hidden = st.logged_in;
  $("#cars").hidden = !st.logged_in;
  clearTimeout(timer);
  const busy = st.cars.some(c => c.job && ["running", "queued"].includes(c.job.state));
  if (st.logged_in) timer = setTimeout(poll, busy ? 700 : 5000);
  const json = JSON.stringify(st);
  if (json === lastJson) return;
  lastJson = json;
  $("#where").innerHTML = st.local
    ? `Saving to <code>${esc(st.out)}</code>`
    : `Download the packages first, then save each file to this device.`;
  $("#list").innerHTML = st.cars.map(carCard).join("");
  $("#logout").disabled = busy;
}

async function poll() {
  try { $("#carsMsg").textContent = ""; render(await api("/api/state")); }
  catch (e) { $("#carsMsg").textContent = e.message; timer = setTimeout(poll, 4000); }
}

$("#loginForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const f = ev.target, btn = $("#loginBtn"), msg = $("#loginMsg");
  btn.disabled = true; msg.className = "msg muted"; msg.textContent = "Logging in and checking your cars… (this can take a minute)";
  try {
    const st = await api("/api/login", {email: f.email.value, password: f.password.value});
    f.password.value = ""; msg.textContent = "";
    render(st);
  } catch (e) {
    msg.className = "msg err"; msg.textContent = e.message;
  } finally { btn.disabled = false; }
});

$("#logout").addEventListener("click", async () => {
  try { lastJson = ""; render(await api("/api/logout", {})); } catch (e) { $("#carsMsg").textContent = e.message; }
});

$("#list").addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-act]");
  if (!b) return;
  $("#carsMsg").textContent = "";
  try {
    const st = await api("/api/" + b.dataset.act, {id: Number(b.dataset.id)});
    if (b.dataset.act === "download") { lastJson = ""; render(st); }
  } catch (e) { $("#carsMsg").textContent = e.message; }
});

poll();
</script>
</body>
</html>
"""


def main() -> None:
    ap = argparse.ArgumentParser(description="Local web app to download the pending OTA update of Leapmotor cars.")
    ap.add_argument("--out", type=Path, default=Path(f"leapmotor-ota-{datetime.now():%Y%m%d}"), help="output folder")
    ap.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765)")
    ap.add_argument("--share", action="store_true", help="also publish the app on the internet with Tailscale Funnel")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    ap.add_argument("--cert", type=Path, help="app client certificate (app.crt); downloaded if omitted")
    ap.add_argument("--key", type=Path, help="app client key (app.key); downloaded if omitted")
    args = ap.parse_args()
    if bool(args.cert) != bool(args.key):
        die("pass both --cert and --key, or neither")

    app = App(args.out, args.cert, args.key)
    token = secrets.token_urlsafe(24)
    ts_exe = public_host = None
    if args.share:
        ts_exe = tailscale_exe()
        public_host = ts_json(ts_exe, "status").get("Self", {}).get("DNSName", "").rstrip(".") or None
    try:
        server = Server(("127.0.0.1", args.port), make_handler(app, token, args.port, public_host))
    except OSError as exc:
        die(f"cannot listen on 127.0.0.1:{args.port} ({exc}); try --port")
    tmp = private_tempdir(args.port)

    url = f"http://127.0.0.1:{args.port}/"
    if args.share:
        ts_exe, public_host = funnel_on(args.port)
    print(f"Leapmotor OTA downloader running at {url}  (Ctrl+C to stop)")
    if args.share:
        print(f"PUBLIC LINK (send this):  https://{public_host}/")
    print(f"Files go to {args.out.resolve()}", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        if ts_exe and args.share:
            funnel_off(ts_exe)
            print("Public link turned off.")
        app.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        server.server_close()


if __name__ == "__main__":
    main()
