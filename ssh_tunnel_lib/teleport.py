# Copyright (C) 2026  Altaramis
# SPDX-License-Identifier: GPL-3.0-or-later
"""Teleport integration through the ``tsh`` client: session check, login, SSH transport and certificate auth."""

import json
import logging
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import paramiko

logger = logging.getLogger('ssh_tunnel_lib')

_KEY_CLASSES = (
    paramiko.RSAKey,
    paramiko.ECDSAKey,
    paramiko.Ed25519Key,
)


# Values of ``tsh login --mfa-mode`` offered by the application ('auto' = tsh default, flag omitted).
MFA_MODES = ('auto', 'otp', 'browser')


class TeleportError(Exception):
    """Any failure while talking to ``tsh``."""


class TeleportSessionExpired(TeleportError):
    """No valid Teleport certificate: the user has to log in again."""


def strip_scheme(addr: str) -> str:
    """Remove a leading ``https://`` or ``http://``."""
    for prefix in ('https://', 'http://'):
        if addr.startswith(prefix):
            return addr[len(prefix):]
    return addr


def find_tsh(tsh_path: str = '') -> str:
    """Return the path of the ``tsh`` executable, or '' when it cannot be found."""
    if tsh_path:
        return tsh_path if Path(tsh_path).is_file() else ''
    return shutil.which('tsh') or ''


def _require_tsh(tele: Dict[str, Any]) -> str:
    tsh = find_tsh(tele.get('tsh_path', ''))
    if not tsh:
        raise TeleportError("'tsh' not found. Install the Teleport client or set 'tsh_path' in the app config.")
    return tsh


def _proxy_addr(tele: Dict[str, Any]) -> str:
    return strip_scheme(tele.get('proxy') or tele.get('cluster') or '')


def _no_window_flags() -> Dict[str, Any]:
    # Avoids a console window flashing for each background tsh call in the windowless Windows build.
    if sys.platform == 'win32':
        return {'creationflags': subprocess.CREATE_NO_WINDOW}
    return {}


def _run_tsh(tsh: str, *args: str, timeout: int = 10) -> Dict[str, Any]:
    logger.debug('tsh %s', ' '.join(args))
    try:
        result = subprocess.run(
            [tsh, *args], capture_output=True, text=True, timeout=timeout, **_no_window_flags(),
        )
    except subprocess.TimeoutExpired as exc:
        raise TeleportError(f"tsh timed out after {timeout}s") from exc
    except OSError as exc:
        raise TeleportError(f"Cannot run tsh: {exc}") from exc
    if result.returncode != 0:
        raise TeleportError(result.stderr.strip() or f"tsh exited with code {result.returncode}")
    out = result.stdout.strip()
    return json.loads(out) if out.startswith('{') else {}


# ------------------------------------------------------------------
# Session
# ------------------------------------------------------------------

def is_logged_in(tele: Dict[str, Any]) -> bool:
    """True when ``tsh status`` reports a certificate that has not expired yet."""
    tsh = _require_tsh(tele)
    args = ['status', '--format=json']
    proxy = _proxy_addr(tele)
    if proxy:
        args.append(f'--proxy={proxy}')
    try:
        data = _run_tsh(tsh, *args)
    except TeleportError as exc:
        logger.debug('tsh status failed (%s) - treated as logged out', exc)
        return False
    active = data.get('active', {})
    # tsh < 14 reports camelCase, tsh >= 14 snake_case.
    valid_until = active.get('valid_until') or active.get('validUntil', '')
    if not valid_until:
        return False
    try:
        expires = datetime.fromisoformat(valid_until.replace('Z', '+00:00'))
    except ValueError:
        return False
    return expires > datetime.now(timezone.utc)


def require_session(tele: Dict[str, Any]) -> None:
    """Raise :class:`TeleportSessionExpired` unless a valid Teleport session exists."""
    if not is_logged_in(tele):
        raise TeleportSessionExpired("Teleport session expired - start the profile manually to log in again.")


def build_login_command(tsh: str, tele: Dict[str, Any]) -> List[str]:
    """Argument list of ``tsh login``; the MFA mode is passed through ``--mfa-mode`` unless it is 'auto'."""
    cmd = [tsh, 'login', f'--proxy={_proxy_addr(tele)}']
    if tele.get('user'):
        cmd.append(f"--user={tele['user']}")
    mode = tele.get('mfa')
    if mode in MFA_MODES and mode != 'auto':
        cmd.append(f'--mfa-mode={mode}')
    return cmd


def _terminal_command(cmd: List[str]) -> Optional[List[str]]:
    """Wrap *cmd* so that it runs in a visible terminal; None when no terminal is available."""
    if sys.platform == 'darwin':
        script = f'tell application "Terminal" to do script {json.dumps(shlex.join(cmd))}'
        return ['osascript', '-e', script]
    for term, flag in (('gnome-terminal', '--'), ('konsole', '-e'), ('xterm', '-e')):
        path = shutil.which(term)
        if path:
            return [path, flag, *cmd]
    return None


def start_interactive_login(tele: Dict[str, Any]) -> None:
    """Open ``tsh login`` in a visible terminal: tsh itself prompts for the password, TOTP code or browser SSO."""
    cmd = build_login_command(_require_tsh(tele), tele)
    logger.info('Opening a terminal for tsh login (proxy=%s)', _proxy_addr(tele))
    if sys.platform == 'win32':
        subprocess.Popen(cmd, close_fds=True, creationflags=subprocess.CREATE_NEW_CONSOLE)
        return
    wrapped = _terminal_command(cmd)
    if wrapped is None:
        raise TeleportError("No terminal found to run 'tsh login'. Log in from a terminal, then start the profile.")
    subprocess.Popen(wrapped, close_fds=True)


def wait_for_login(tele: Dict[str, Any], timeout: float = 120.0, interval: float = 2.0) -> None:
    """Poll ``tsh status`` until the session is valid. Raises :class:`TeleportError` on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if is_logged_in(tele):
            logger.info('Teleport login succeeded')
            return
        time.sleep(interval)
    raise TeleportError("Teleport login was not completed in time.")


# ------------------------------------------------------------------
# SSH transport
# ------------------------------------------------------------------

def build_proxy_command(tsh: str, tele: Dict[str, Any], login: str, host: str, port: int) -> List[str]:
    """Argument list of ``tsh proxy ssh``, which relays an SSH session to *host*:*port* through Teleport."""
    cmd = [tsh, 'proxy', 'ssh']
    cluster = strip_scheme(tele.get('cluster') or '')
    if cluster:
        cmd.append(f'--cluster={cluster}')
    proxy = _proxy_addr(tele)
    if proxy:
        cmd.append(f'--proxy={proxy}')
    if login:
        cmd.append(f'--login={login}')
    cmd.append(f'{host}:{port}')
    return cmd


def _write_all(pipe: Any, data: bytes) -> None:
    # A raw (bufsize=0) pipe may accept only part of the data per write.
    view = memoryview(data)
    while view:
        written = pipe.write(view)
        view = view[written:]


def open_teleport_socket(tele: Dict[str, Any], host: str, port: int, login: str) -> socket.socket:
    """Start ``tsh proxy ssh`` and return a real socket wired to its stdin/stdout.

    paramiko.ProxyCommand fails on Windows (select() accepts sockets only, not pipes),
    so the subprocess is bridged to a connected socket pair on every platform.
    """
    tsh = _require_tsh(tele)
    cmd = build_proxy_command(tsh, tele, login, host, port)
    logger.debug('Teleport transport: %s', ' '.join(cmd))
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, **_no_window_flags(),
    )
    ours, theirs = socket.socketpair()

    def _proc_to_sock() -> None:
        try:
            while True:
                data = proc.stdout.read(4096)
                if not data:
                    break
                theirs.sendall(data)
        except Exception:
            pass
        finally:
            try:
                theirs.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    def _sock_to_proc() -> None:
        try:
            while True:
                data = theirs.recv(4096)
                if not data:
                    break
                _write_all(proc.stdin, data)
        except Exception:
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            try:
                theirs.close()
            except Exception:
                pass

    def _log_stderr() -> None:
        try:
            for raw in iter(proc.stderr.readline, b''):
                line = raw.decode('utf-8', errors='replace').strip()
                if line:
                    logger.warning('tsh proxy: %s', line)
        except Exception:
            pass

    for target in (_proc_to_sock, _sock_to_proc, _log_stderr):
        threading.Thread(target=target, daemon=True).start()
    return ours


# ------------------------------------------------------------------
# Certificate authentication
# ------------------------------------------------------------------

def load_teleport_key(tele: Dict[str, Any]) -> Optional[paramiko.PKey]:
    """Load the key and SSH certificate that ``tsh login`` stored under ``~/.tsh``.

    Returns None when they are missing so that the caller can fall back on the SSH agent.
    """
    proxy_host = _proxy_addr(tele).split(':')[0]
    user = tele.get('user') or ''
    key_dir = Path.home() / '.tsh' / 'keys' / proxy_host
    key_path = key_dir / user
    if not user or not key_path.is_file():
        logger.warning('Teleport key not found: %s', key_path)
        return None

    pkey: Optional[paramiko.PKey] = None
    last_exc: Optional[Exception] = None
    for klass in _KEY_CLASSES:
        try:
            pkey = klass.from_private_key_file(str(key_path))
            break
        except Exception as exc:
            last_exc = exc
    if pkey is None:
        raise TeleportError(f"Cannot load Teleport key {key_path}: {last_exc}")

    cert_dir = key_dir / f'{user}-ssh'
    cluster = strip_scheme(tele.get('cluster') or '').split(':')[0]
    cert_path = cert_dir / f'{cluster}-cert.pub'
    if not cert_path.is_file():
        # The Teleport cluster name does not always match the proxy host name.
        candidates = sorted(cert_dir.glob('*-cert.pub'), key=lambda p: p.stat().st_mtime, reverse=True)
        cert_path = candidates[0] if candidates else cert_path
    if not cert_path.is_file():
        raise TeleportError(f"Teleport SSH certificate not found in {cert_dir}")
    try:
        pkey.load_certificate(str(cert_path))
    except Exception as exc:
        raise TeleportError(f"Cannot load Teleport certificate {cert_path}: {exc}") from exc
    return pkey
