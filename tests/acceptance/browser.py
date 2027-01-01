# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Observe just the inspected page over the browser's local DevTools socket."""

import json
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from time import monotonic, sleep

import httpx2
import pytest
from websockets.sync.client import connect

from .paths import TIMEOUT

# Seconds that the first browser gets to show a page of its own.
FIRST_PAGE = 5


def find_browser(commands, windows_path, app):
    """Return the path of one browser, or None if it is not installed."""
    for name in commands:
        if path := shutil.which(name):
            return path
    if sys.platform == "win32" and windows_path:
        for key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            if root := os.getenv(key):
                candidate = Path(root) / windows_path
                if candidate.is_file():
                    return str(candidate)
    if sys.platform == "darwin":
        candidate = Path(f"/Applications/{app}.app/Contents/MacOS/{app}")
        if candidate.is_file():
            return str(candidate)
    return None


def executable():
    """Return the path of Edge, Chrome or Chromium. Skip the test if none is installed."""
    for commands, windows_path, app in (
        (
            ("msedge", "microsoft-edge", "microsoft-edge-stable"),
            "Microsoft/Edge/Application/msedge.exe",
            "Microsoft Edge",
        ),
        (
            ("google-chrome", "google-chrome-stable", "chrome"),
            "Google/Chrome/Application/chrome.exe",
            "Google Chrome",
        ),
        (("chromium", "chromium-browser"), None, "Chromium"),
    ):
        if path := find_browser(commands, windows_path, app):
            return path
    pytest.skip("Could not find Microsoft Edge, Google Chrome or Chromium. Install one of them.")


class Page:
    """One browser tab, controlled over its DevTools socket."""

    def __init__(self, socket):
        self.socket = socket
        self.ids = count()
        self.events = []

    def receive(self, deadline):
        """Return the next message. Keep it in events if it is an event."""
        message = json.loads(self.socket.recv(timeout=max(0, deadline - monotonic())))
        if "method" in message:
            assert message["method"] != "Inspector.targetCrashed", message
            self.events.append(message)
        return message

    def call(self, method, **params):
        """Send one DevTools command and return its result."""
        number = next(self.ids)
        self.socket.send(json.dumps(dict(id=number, method=method, params=params)))
        deadline = monotonic() + TIMEOUT
        while True:
            message = self.receive(deadline)
            if message.get("id") == number:
                assert "error" not in message, message
                return message["result"]

    def evaluate(self, expression):
        """Return the value of a JavaScript expression in the page."""
        result = self.call(
            "Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True
        )
        assert "exceptionDetails" not in result, result
        return result["result"]["value"]

    def observe(self, path):
        """Open a local file. Return whether it ran a script, and the addresses it requested."""
        self.events.clear()
        url = path.as_uri()
        navigation = self.call("Page.navigate", url=url)
        assert "errorText" not in navigation, navigation
        deadline = monotonic() + TIMEOUT
        while not any(e["method"] == "Page.loadEventFired" for e in self.events):
            self.receive(deadline)
        assert self.evaluate("location.href") == url
        self.evaluate("document.fonts.ready.then(() => true)")
        requests = [
            e["params"]["request"]["url"]
            for e in self.events
            if e["method"] in ("Network.requestWillBeSent", "Network.webSocketCreated")
            and "request" in e["params"]
        ]
        assert requests.count(url) == 1
        network = [u for u in requests if u != url and not u.startswith("data:")]
        network.extend(
            e["params"]["url"] for e in self.events if e["method"] == "Network.webSocketCreated"
        )
        scripts = [
            e
            for e in self.events
            if e["method"] == "Debugger.scriptParsed" and e["params"]["url"] == url
        ]
        executed = self.evaluate("window.executed === true")
        if executed:
            assert scripts
        return executed or bool(scripts), network


@contextmanager
def browser(root):
    """Yield a tab of a browser that has shown its start page. Start another if it has not."""
    # A failed renderer can leave the debugging socket alive for every tab.
    # Retry only startup. Each report and its control are observed exactly once.
    # A busy computer can be slow to show any page, so each browser gets twice the time of the last.
    # The limit leaves room for several slow ones.
    deadline = monotonic() + 8 * TIMEOUT
    problems = []
    for attempt in count():
        assert monotonic() < deadline, f"No browser was ready: {', '.join(problems)}."
        with launch(root / f"profile-{attempt}", FIRST_PAGE * 2**attempt, problems) as page:
            if page is not None:
                yield page
                return
        # A browser that ends at once would otherwise be started many times a second.
        sleep(min(2**attempt, 4))


def address(port_file):
    """Return the port and the path of the DevTools socket, or None while they are not readable."""
    try:
        lines = port_file.read_text().splitlines()
    except (FileNotFoundError, PermissionError):
        # Windows refuses the file while the browser writes it.
        return None
    return (int(lines[0]), lines[1]) if len(lines) == 2 else None


@contextmanager
def launch(profile, patience, problems):
    """Start a browser and yield its tab. If it does not get ready, yield None and add why.

    Its start page has patience seconds to appear.
    """
    port_file = profile / "DevToolsActivePort"
    args = [
        executable(),
        "--headless",
        "--no-sandbox",
        "--no-first-run",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-gpu",
        "--disable-software-rasterizer",
        "--disable-extensions",
        "--disable-component-extensions-with-background-pages",
        "--disable-renderer-backgrounding",
        "--no-default-browser-check",
        "--remote-debugging-port=0",
        f"--user-data-dir={profile}",
        "--window-size=1440,1000",
        "data:text/html,%3Ctitle%3EReady%3C/title%3E",
    ]
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:  # noqa: S603
        try:
            deadline = monotonic() + TIMEOUT
            while (found := address(port_file)) is None:
                if proc.poll() is not None:
                    problems.append(f"one ended with exit code {proc.returncode}")
                elif monotonic() >= deadline:
                    problems.append(f"one gave no readable address within {TIMEOUT} seconds")
                else:
                    sleep(0.05)
                    continue
                yield None
                return
            port, endpoint = found
            probe = monotonic() + patience
            with httpx2.Client(trust_env=False, timeout=TIMEOUT) as client:
                while True:
                    try:
                        pages = client.get(f"http://127.0.0.1:{port}/json/list").json()
                    except httpx2.TransportError:
                        problems.append("one stopped answering before it showed its start page")
                        yield None
                        return
                    ready = [p for p in pages if p["type"] == "page" and p["title"] == "Ready"]
                    if ready:
                        target = ready[0]
                        break
                    if monotonic() >= probe:
                        # The browser can exit without completing the WebSocket close handshake.
                        with connect(
                            f"ws://127.0.0.1:{port}{endpoint}", proxy=None, close_timeout=1
                        ) as ws:
                            Page(ws).call("Browser.close")
                        proc.wait(timeout=TIMEOUT)
                        problems.append(f"one showed no start page within {patience} seconds")
                        yield None
                        return
                    sleep(0.05)
            with connect(
                target["webSocketDebuggerUrl"], proxy=None, open_timeout=TIMEOUT, close_timeout=1
            ) as ws:
                page = Page(ws)
                try:
                    page.call("Page.enable")
                    page.call("Network.enable")
                    page.call("Debugger.enable")
                    yield page
                finally:
                    page.call("Browser.close")
            proc.wait(timeout=TIMEOUT)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=TIMEOUT)
