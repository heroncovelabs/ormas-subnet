"""Bounded OCI verifier primitive, also embedded into prepared client commands.

Standard library only. No worker/model/queue authority. The caller binds the exact
source, image, locks and command into the packet. Candidate and Git stay outside
containers; a private tmpfs volume holds all installation and test output.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import io
import ipaddress
import json
import os
import posixpath
import re
import selectors
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit


# --- graded plain-command mode: begin pytest-profiles ---
_PYTEST_PROFILE_IDS = frozenset({'linux-python-pytest-v1', 'linux-python-pytest-git-v1'})

# --- graded plain-command mode: end pytest-profiles ---
class RuntimeRefusal(Exception):
    pass


# Rootless daemons may start every container process with umask 0.
UMASK_ARGV = ['/bin/sh', '-c', 'umask 022 && exec "$@"', 'ormas-umask']

_EXTRACT_CHUNK_BYTES = 65536
_EXTRACTION_MEMBERS_PER_SOURCE_FILE = 16


class _ExtractionBudget:
    """Job-wide aggregate byte/member cap for every dependency archive."""

    def __init__(self, cfg=None):
        limits = cfg.get('limits') if isinstance(cfg, dict) else None
        if not isinstance(limits, dict):
            limits = {}
        disk_mib = limits.get('disk_mib', 4096)
        max_files = limits.get('max_files', 10000)
        if type(disk_mib) is not int or disk_mib < 1:
            disk_mib = 4096
        if type(max_files) is not int or max_files < 1:
            max_files = 10000
        self.byte_cap = disk_mib * 1024 * 1024
        self.member_cap = max_files * _EXTRACTION_MEMBERS_PER_SOURCE_FILE
        self.bytes_used = 0
        self.members_used = 0

    def reserve(self, size, members=1):
        if (type(size) is not int or type(members) is not int
                or size < 0 or members < 0
                or self.bytes_used + size > self.byte_cap
                or self.members_used + members > self.member_cap):
            raise RuntimeRefusal('extraction_budget_exceeded')
        self.bytes_used += size
        self.members_used += members


def _stream_member(source, destination, *, size, budget, refusal, algorithm='sha256'):
    """Hash/copy one archive member in bounded chunks under the job budget."""
    if type(size) is not int or size < 0:
        raise RuntimeRefusal(refusal)
    budget.reserve(size, 1)
    digest = hashlib.new(algorithm)
    total = 0
    try:
        while total < size:
            chunk = source.read(min(_EXTRACT_CHUNK_BYTES, size - total)) if source is not None else b''
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if total != size:
            raise RuntimeRefusal(refusal)
        if source is not None and source.read(1):
            raise RuntimeRefusal(refusal)
    except RuntimeRefusal:
        raise
    except Exception:
        raise RuntimeRefusal(refusal) from None
    return digest.hexdigest()


def _temporary_member(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.ormas-member-', dir=str(directory))
    return fd, Path(name)


def _commit_member(temporary, target, mode):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(temporary, mode)
    os.replace(temporary, target)


# These helpers live in the client-owned driver, never in the candidate. The
# socket is mounted only there. Requests can execute only in the named candidate
# container; neither host commands nor driver paths are accepted by the bridge.
PYTHON_ACCEPTANCE_HELPER = '''"""Ormas external acceptance: observe the isolated candidate."""
import base64, json, socket
def run(argv, timeout_s=30):
    request = json.dumps({"argv": argv, "timeout_s": timeout_s}).encode() + b"\\n"
    if len(request) > 65536:
        raise RuntimeError("candidate_request_limit")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(timeout_s + 5)
        channel.connect("/ormas/bridge/socket")
        channel.sendall(request)
        raw = bytearray()
        while not raw.endswith(b"\\n"):
            block = channel.recv(65536)
            if not block or len(raw) + len(block) > 1500000:
                raise RuntimeError("candidate_bridge_unavailable")
            raw.extend(block)
    result = json.loads(raw)
    if "error" in result:
        raise RuntimeError(result["error"])
    return {"returncode": result["returncode"], "output": base64.b64decode(result["output"]).decode("utf-8", "replace")}
'''

# --- graded plain-command mode: begin driver ---
# DRAFT Graded compiler, not the served Verified compiler.
CANDIDATE_PYTEST_DRIVER = '''import json, sys
sys.path.insert(0, "/ormas/helpers")
from ormas_acceptance import run
result = run(json.loads(sys.argv[1]), timeout_s=int(sys.argv[2]))
# JSON escaping can expand one non-BMP character to twelve bytes.
tail_chars = max(0, (int(sys.argv[3]) - 128) // 12)
result["output"] = result["output"][-tail_chars:] if tail_chars else ""
print(json.dumps(result, separators=(",", ":")))
raise SystemExit(0 if result["returncode"] == 0 else 1 if result["returncode"] == 1 else 2)
'''

# Card 8f2d6e06: the candidate run completed and its own well-formed report (or
# the bridge's output cap) shows errors, not assertions. Distinct from 86 so the
# seat can attribute it only after a green base run of the same command; the
# reason line is the one consumers already read for these outcomes.
CANDIDATE_ERROR_EXIT = 87


def candidate_error(reason):
    sys.stderr.write('ormas-oci-verifier-v1: ' + reason + '\n')
    sys.stderr.flush()
    return CANDIDATE_ERROR_EXIT


def candidate_error_report(raw, returncode):
    """Candidate evidence in a well-formed pytest JUnit report, read with pytest's own exit status.

    pytest 8.4.2 (the lock): 0 with every executed test skipped; 1 with
    non-assertion failures, setup/teardown errors or strict XPASS; 2 (interrupted)
    only with a recorded collection error; 5 (no tests collected) with no
    executed test. Interrupted collection writes the same zero-test report as
    "no tests" and an interrupted run leaves a nameless <testcase/>; neither is
    candidate evidence. A truncated, entity-bearing or foreign document is not one.
    """
    if b'<!DOCTYPE' in raw or b'<!ENTITY' in raw:
        return False
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return False
    suites = [root] if root.tag == 'testsuite' else list(root) if root.tag == 'testsuites' else []
    if not suites or any(suite.tag != 'testsuite' or any(
            not (suite.get(key) or '').isdigit() for key in ('tests', 'errors', 'failures', 'skipped'))
            for suite in suites):
        return False
    cases = list(root.iter('testcase'))
    if any(not case.get('name') for case in cases) or structured_result('junit-file', raw) != 'setup':
        return False
    skipped = all(case.find('skipped') is not None for case in cases)
    if returncode == 0:
        return bool(cases) and skipped
    if returncode == 1:
        return any(case.find('failure') is not None or case.find('error') is not None for case in cases)
    if returncode == 2:
        return any(case.find('error') is not None for case in cases)
    if returncode == 5:
        return skipped
    return False

# --- graded plain-command mode: end driver ---
NODE_ACCEPTANCE_HELPER = '''"use strict";
const net = require("node:net");
exports.run = (argv, timeout_s = 30) => new Promise((resolve, reject) => {
  const request = JSON.stringify({argv, timeout_s}) + "\\n";
  if (Buffer.byteLength(request) > 65536) return reject(new Error("candidate_request_limit"));
  const socket = net.createConnection("/ormas/bridge/socket");
  let raw = Buffer.alloc(0);
  socket.setTimeout((timeout_s + 5) * 1000, () => socket.destroy(new Error("candidate_bridge_timeout")));
  socket.on("error", reject);
  socket.on("connect", () => socket.write(request));
  socket.on("data", chunk => {
    raw = Buffer.concat([raw, chunk]);
    if (raw.length > 1500000) return socket.destroy(new Error("candidate_response_limit"));
    if (raw[raw.length - 1] !== 10) return;
    socket.end();
    try {
      const result = JSON.parse(raw.toString("utf8"));
      if (result.error) return reject(new Error(result.error));
      resolve({returncode: result.returncode, output: Buffer.from(result.output, "base64").toString("utf8")});
    } catch (error) { reject(error); }
  });
  socket.on("end", () => { if (!raw.length || raw[raw.length - 1] !== 10) reject(new Error("candidate_bridge_unavailable")); });
});
'''

# --- graded plain-command mode: begin node-driver ---
_NODE_STRUCTURED_KINDS = frozenset({'node-junit', 'vitest-junit', 'tsc-noemit', 'jest-json'})
_GO_STRUCTURED_KINDS = frozenset({'go-json'})
_CARGO_STRUCTURED_KINDS = frozenset({'cargo-json'})

CANDIDATE_NODE_DRIVER = r'''"use strict";
const fs = require("node:fs");
const {spawn} = require("node:child_process");

function finish(payload, kind) {
  process.stdout.write(JSON.stringify(payload) + "\n");
  const assertionFailure = payload.returncode === 1 ||
    (kind === "tsc-noemit" && payload.returncode === 2);
  process.exitCode = payload.returncode === 0 ? 0 : assertionFailure ? 1 : 2;
}

function execute(spec, timeout_s, cap) {
  return new Promise((resolve, reject) => {
    if (!spec || !Array.isArray(spec.argv) || !spec.argv.length ||
        !spec.argv.every(value => typeof value === "string" && value.length > 0) ||
        !["node-junit", "vitest-junit", "tsc-noemit", "jest-json"].includes(spec.kind) ||
        typeof spec.report_path !== "string" || !Number.isInteger(timeout_s) ||
        !Number.isInteger(cap) || timeout_s < 1 || cap < 1) {
      reject(new Error("invalid_candidate_driver_request"));
      return;
    }
    const child = spawn(spec.argv[0], spec.argv.slice(1), {
      shell: false, stdio: ["ignore", "pipe", "pipe"]
    });
    let stdout = [], stderr = [], captured = 0;
    let spawnError = "", timedOut = false, outputLimited = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeout_s * 1000);
    function collect(target, chunk) {
      if (outputLimited) return;
      captured += chunk.length;
      if (captured > cap) {
        outputLimited = true;
        child.kill("SIGKILL");
        return;
      }
      target.push(chunk);
    }
    child.stdout.on("data", chunk => collect(stdout, chunk));
    child.stderr.on("data", chunk => collect(stderr, chunk));
    child.on("error", error => { spawnError = error.message; });
    child.on("close", code => {
      clearTimeout(timer);
      const abnormal = Boolean(spawnError || timedOut || outputLimited || !Number.isInteger(code));
      let returncode = code;
      if (spawnError) returncode = 127;
      else if (timedOut) returncode = 124;
      else if (outputLimited) returncode = 125;
      else if (!Number.isInteger(returncode)) returncode = 128;
      const output = Buffer.concat(stdout).toString("utf8");
      let errors = Buffer.concat(stderr).toString("utf8");
      if (spawnError) errors += (errors ? "\n" : "") + spawnError;
      if (timedOut) errors += (errors ? "\n" : "") + "candidate_timeout";
      if (outputLimited) errors += (errors ? "\n" : "") + "candidate_output_limit";
      let report = null;
      if (!abnormal) {
        try {
          if (spec.kind === "node-junit") report = output;
          if (spec.kind === "vitest-junit" || spec.kind === "jest-json") {
            const stat = fs.lstatSync(spec.report_path);
            if (!stat.isFile()) throw new Error("candidate_report_not_regular_file");
            if (stat.size > cap) {
              returncode = 125;
              errors += (errors ? "\n" : "") + "candidate_report_output_limit";
            } else {
              report = fs.readFileSync(spec.report_path, "utf8");
            }
          }
        } catch (_) {
          report = null;
        }
      }
      resolve({returncode, stdout: spec.kind === "node-junit" ? "" : output, stderr: errors, report});
    });
  });
}

async function main() {
  const spec = JSON.parse(process.argv[2]);
  const timeout_s = Number(process.argv[3]);
  const cap = Number(process.argv[4]);
  if (process.argv[5] === "--bridge") {
    const {run} = require("/ormas/helpers/ormas_acceptance.js");
    const result = await run([
      "node", "/ormas/helpers/ormas_candidate.js",
      JSON.stringify(spec), String(timeout_s), String(cap)
    ], timeout_s);
    process.stdout.write(result.output);
    process.exitCode = result.returncode === 0 ? 0 : result.returncode === 1 ? 1 : 2;
    return;
  }
  finish(await execute(spec, timeout_s, cap), spec.kind);
}

main().catch(error => {
  process.stderr.write("ormas-node-candidate: " + error.message + "\n");
  process.exitCode = 2;
});
'''


def _node_result_report(kind, raw, *, allow_missing=False):
    """Unwrap trusted driver JSON; never infer evidence from printed markers."""
    try:
        payload = json.loads(raw)
        if (not isinstance(payload, dict)
                or set(payload) != {'returncode', 'stdout', 'stderr', 'report'}
                or type(payload['returncode']) is not int
                or not isinstance(payload['stdout'], str)
                or not isinstance(payload['stderr'], str)
                or not (payload['report'] is None or isinstance(payload['report'], str))):
            raise ValueError
    except (ValueError, TypeError, UnicodeError):
        raise RuntimeRefusal('structured_test_report_missing') from None
    if kind == 'tsc-noemit':
        return raw, payload
    if payload['report'] is None:
        if not allow_missing:
            raise RuntimeRefusal('structured_test_report_missing')
        return None, payload
    return payload['report'].encode(), payload


def _go_result_report(kind, raw, *, allow_missing=False):
    if kind != 'go-json':
        raise RuntimeRefusal('structured_test_report_missing')
    return _node_result_report(kind, raw, allow_missing=allow_missing)

# --- graded plain-command mode: end node-driver ---

NODE_HTTP_HELPER = NODE_ACCEPTANCE_HELPER + r'''
const {test} = require("/work/node_modules/@playwright/test");
const origin = "http://ormas-app.invalid";
const hop = new Set(["host","connection","content-length","transfer-encoding","upgrade",
  "proxy-authorization","proxy-authenticate","keep-alive","te","trailer"]);
let contexts = [], refusals = [], pageGuards = [];
const activeRoutes = new Set();
const guardedPages = new WeakMap();
function rpc(body) {
  return new Promise((resolve, reject) => {
    const request = JSON.stringify(body) + "\n";
    if (Buffer.byteLength(request) > 65536) return reject(new Error("candidate_request_limit"));
    const socket = net.createConnection("/ormas/bridge/socket");
    let raw = Buffer.alloc(0);
    socket.setTimeout(35000, () => socket.destroy(new Error("candidate_bridge_timeout")));
    socket.on("error", reject);
    socket.on("connect", () => socket.write(request));
    socket.on("data", chunk => {
      raw = Buffer.concat([raw, chunk]);
      if (raw.length > 1500000) return socket.destroy(new Error("candidate_response_limit"));
      if (raw[raw.length - 1] !== 10) return;
      socket.end();
      try {
        const result = JSON.parse(raw.toString("utf8"));
        if (result.error) reject(new Error(result.error));
        else resolve(result);
      } catch (error) { reject(error); }
    });
    socket.on("end", () => {
      if (!raw.length || raw[raw.length - 1] !== 10) reject(new Error("candidate_bridge_unavailable"));
    });
  });
}
function refuse(reason) {
  const report = rpc({refusal: reason}).catch(() => {});
  refusals.push(report);
  return report;
}
function supportedURL(value) {
  try {
    const url = new URL(value);
    return url.protocol === "http:" && url.origin === origin;
  } catch (_) { return false; }
}
test.afterEach(async () => {
  await Promise.all(pageGuards);
  while (activeRoutes.size) await Promise.allSettled([...activeRoutes]);
  for (const context of contexts) {
    for (const page of context.pages()) {
      for (const frame of page.frames()) {
        if (!supportedURL(frame.url()))
          await refuse("unsupported_browser_navigation");
      }
    }
    await context.close();
  }
  await Promise.all(refusals);
  contexts = []; refusals = []; pageGuards = [];
});
function guardPage(context, page) {
  if (guardedPages.has(page)) return guardedPages.get(page);
  const setup = (async () => {
    const session = await context.newCDPSession(page);
    await session.send("Page.enable");
    for (const event of ["Page.frameScheduledNavigation", "Page.frameRequestedNavigation",
      "Page.frameStartedNavigating", "Page.windowOpen"]) {
      session.on(event, value => {
        if (value.url && !supportedURL(value.url))
          void refuse("unsupported_browser_navigation");
      });
    }
    page.on("framenavigated", frame => {
      if (!supportedURL(frame.url()))
        void refuse("unsupported_browser_navigation");
    });
    page.on("download", () => { void refuse("unsupported_browser_download"); });
  })().catch(async () => { await refuse("candidate_http_bridge_failed"); });
  guardedPages.set(page, setup); pageGuards.push(setup);
  return setup;
}
exports.openApp = async browser => {
  if (browser.contexts().length) {
    await refuse("unsupported_browser_navigation");
    throw new Error("openApp requires the browser fixture without an existing page/context");
  }
  const context = await browser.newContext({
    serviceWorkers: "block", acceptDownloads: false, baseURL: origin
  });
  contexts.push(context);
  context.setDefaultTimeout(10000);
  context.setDefaultNavigationTimeout(15000);
  context.on("page", page => { void guardPage(context, page); });
  await context.routeWebSocket(/.*/, async ws => {
    await refuse("unsupported_browser_websocket");
    ws.close({code: 1008, reason: "unsupported in this profile"});
  });
  async function observeRoute(route) {
    const request = route.request();
    if (!supportedURL(request.url())) {
      await refuse("unsupported_browser_origin");
      return route.abort();
    }
    try {
      const url = new URL(request.url()), headers = {};
      for (const [key, value] of Object.entries(await request.allHeaders())) {
        if (!hop.has(key) && key !== "accept-encoding") headers[key] = value;
      }
      const observed = await rpc({http: {
        method: request.method(), path: url.pathname + url.search, headers,
        body: (request.postDataBuffer() || Buffer.alloc(0)).toString("base64")
      }, timeout_s: 30});
      await route.fulfill({status: observed.http.status, headers: observed.http.headers,
        body: Buffer.from(observed.http.body, "base64")});
    } catch (_) {
      await refuse("candidate_http_bridge_failed");
      await route.abort().catch(() => {});
    }
  }
  await context.route(/.*/, route => {
    const observation = observeRoute(route);
    activeRoutes.add(observation);
    void observation.finally(() => activeRoutes.delete(observation)).catch(() => {});
    return observation;
  });
  const page = await context.newPage();
  await guardPage(context, page);
  await page.goto(origin);
  return page;
};
'''

# The candidate cannot replace this core-only program, executable, argv or pipe.
# It runs under a separate UID in the candidate's network namespace, with cwd=/.
NODE_HTTP_PROBE = r'''
"use strict";
const http = require("node:http");
const cfg = JSON.parse(Buffer.from(process.argv[1], "base64").toString("utf8"));
let finished = false;
function finish(value) {
  if (finished) return;
  finished = true;
  process.stdout.write(JSON.stringify(value) + "\n");
}
function fail(reason) { finish({error: reason}); }
const request = http.request({
  host: "127.0.0.1", port: cfg.port, path: cfg.path, method: cfg.method,
  maxHeaderSize: 16384, agent: false,
  headers: {...cfg.headers, host: "ormas-app.invalid", "accept-encoding": "identity",
    connection: "close", "content-length": Buffer.from(cfg.body, "base64").length}
}, response => {
  const chunks = [], headers = {};
  let size = 0;
  const hop = new Set(["host","connection","content-length","transfer-encoding","upgrade",
    "proxy-authorization","proxy-authenticate","keep-alive","te","trailer"]);
  for (let i = 0; i < response.rawHeaders.length; i += 2) {
    const key = response.rawHeaders[i].toLowerCase(), value = response.rawHeaders[i+1];
    if (hop.has(key)) continue;
    if (key in headers && key !== "set-cookie") {
      fail("candidate_http_duplicate_header"); response.destroy(); return;
    }
    headers[key] = key in headers ? headers[key] + "\n" + value : value;
  }
  response.on("data", chunk => {
    size += chunk.length;
    if (size > cfg.cap) {
      fail("candidate_http_response_limit"); response.destroy(); return;
    }
    chunks.push(chunk);
  });
  response.on("end", () => {
    if (!response.complete) return fail("candidate_http_response_incomplete");
    finish({status: response.statusCode, headers, body: Buffer.concat(chunks).toString("base64")});
  });
  response.on("error", () => fail("candidate_http_response_incomplete"));
  response.on("aborted", () => fail("candidate_http_response_incomplete"));
});
request.on("upgrade", (_, socket) => { fail("candidate_http_upgrade_unsupported"); socket.destroy(); });
request.on("error", error => fail(error.code === "ECONNREFUSED" ?
  "candidate_http_connection_refused" : "candidate_http_transport_failed"));
request.setTimeout(cfg.timeout_ms, () => { fail("candidate_http_timeout"); request.destroy(); });
const deadline = setTimeout(() => {
  fail("candidate_http_timeout"); request.destroy();
}, cfg.timeout_ms);
deadline.unref();
request.end(Buffer.from(cfg.body, "base64"));
'''

# --- graded plain-command mode: begin cleanup-guard ---
_CLEANUP_GUARD = r'''
import json,os,shutil,subprocess,sys,time
parent,seconds,scratch,containers,volumes,*external=json.loads(sys.argv[1])
deadline=time.monotonic()+seconds
while time.monotonic()<deadline:
    try: os.kill(parent,0)
    except ProcessLookupError: break
    time.sleep(.2)
for argv in (['docker','rm','-f',*containers],['docker','volume','rm',*volumes]):
    try: subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
    except (OSError,subprocess.TimeoutExpired): pass
for cleanup_root in (*external,scratch):
    if cleanup_root and os.path.isdir(cleanup_root):
        for root,dirs,files in os.walk(cleanup_root,topdown=True,followlinks=False):
            try: os.chmod(root,0o700)
            except OSError: pass
        shutil.rmtree(cleanup_root,ignore_errors=True)
'''
# served: _CLEANUP_GUARD = r'''
# served: import json,os,shutil,stat,subprocess,sys,time
# served: payload=json.loads(sys.argv[1])
# served: parent,seconds,scratch,containers,volumes=payload[:5]
# served: docker_pin=payload[5] if len(payload)>5 else None
# served: 
# served: def _check_pin(pin):
# served:     parts,uid,pdev,pino,sdev,sino=pin
# served:     flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0)
# served:     dfd=None
# served:     try:
# served:         dfd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|getattr(os,'O_CLOEXEC',0))
# served:         for component in parts[:-1]:
# served:             child=os.open(component,flags,dir_fd=dfd)
# served:             os.close(dfd)
# served:             dfd=child
# served:         info=os.fstat(dfd)
# served:         if (info.st_dev,info.st_ino)!=(pdev,pino):
# served:             return False
# served:         info=os.stat(parts[-1],dir_fd=dfd,follow_symlinks=False)
# served:         return (stat.S_ISSOCK(info.st_mode) and info.st_uid==uid
# served:                 and (info.st_dev,info.st_ino)==(sdev,sino))
# served:     except OSError:
# served:         return False
# served:     finally:
# served:         if dfd is not None:
# served:             try: os.close(dfd)
# served:             except OSError: pass
# served: 
# served: pinned_fd=None
# served: if docker_pin is not None and hasattr(os,'O_PATH'):
# served:     parts,uid,pdev,pino,sdev,sino=docker_pin
# served:     dfd=None
# served:     candidate=None
# served:     try:
# served:         if _check_pin(docker_pin):
# served:             dfd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|getattr(os,'O_CLOEXEC',0))
# served:             for component in parts[:-1]:
# served:                 child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0),dir_fd=dfd)
# served:                 os.close(dfd)
# served:                 dfd=child
# served:             candidate=os.open(parts[-1],os.O_PATH|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0),dir_fd=dfd)
# served:             info=os.fstat(candidate)
# served:             if (stat.S_ISSOCK(info.st_mode) and info.st_uid==uid
# served:                     and (info.st_dev,info.st_ino)==(sdev,sino)):
# served:                 pinned_fd=candidate
# served:                 candidate=None
# served:     except OSError:
# served:         pass
# served:     finally:
# served:         if candidate is not None:
# served:             try: os.close(candidate)
# served:             except OSError: pass
# served:         if dfd is not None:
# served:             try: os.close(dfd)
# served:             except OSError: pass
# served: deadline=time.monotonic()+seconds
# served: while time.monotonic()<deadline:
# served:     try: os.kill(parent,0)
# served:     except ProcessLookupError: break
# served:     time.sleep(.2)
# served: for argv in (['docker','rm','-f',*containers],['docker','volume','rm',*volumes]):
# served:     if docker_pin is not None and not _check_pin(docker_pin):
# served:         break
# served:     try: subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
# served:     except (OSError,subprocess.TimeoutExpired): pass
# served: if os.path.isdir(scratch):
# served:     for root,dirs,files in os.walk(scratch,topdown=True,followlinks=False):
# served:         try: os.chmod(root,0o700)
# served:         except OSError: pass
# served:     shutil.rmtree(scratch,ignore_errors=True)
# served: if pinned_fd is not None:
# served:     try: os.close(pinned_fd)
# served:     except OSError: pass
# served: '''
# --- graded plain-command mode: end cleanup-guard ---

# A candidate call whose process spawn failed (a program the image does not
# provide, or an OS refusal) shows pytest's failing frame inside the standard
# library's subprocess.py raising the OSError. The error type is tied to that
# frame: in the long/auto/line tracebacks it follows the frame on the same
# line, in the short traceback its ``E`` line follows the frame's source. A
# test that itself raises FileNotFoundError on a data file, or a
# CalledProcessError beside another test's unrelated OSError, is a plain red.
_SPAWN_TYPES = rb'(?:FileNotFoundError|PermissionError|BlockingIOError|ProcessLookupError|OSError)\b'
_SPAWN = re.compile(
    rb'^\S*/python3\.\d+/subprocess\.py:\d+: (?:' + _SPAWN_TYPES
    + rb'|in \w+\n(?:[ \t].*\n|\n)*?E\s+' + _SPAWN_TYPES + rb')', re.M)


def candidate_spawn_failure(output):
    """True when a failed candidate call's output shows a process spawn that failed."""
    return bool(_SPAWN.search(output))


class CandidateBridge:
    """A bounded, serial, candidate-only command channel for the trusted driver."""
    def __init__(self, path, execute, *, deadline, cap):
        self.execute, self.deadline, self.cap = execute, deadline, cap
        self.calls = self.used = 0
        self.http_observations = 0
        self.http_execute = None
        self.spawn_failure = False
        self.error = None
        self.stopping = threading.Event()
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(str(path))
        os.chmod(path, 0o600)
        self.socket.listen(1)
        self.socket.settimeout(.1)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stopping.set()
        self.socket.close()
        self.thread.join(timeout=max(1, self.deadline - time.monotonic() + 2))
        if self.thread.is_alive():
            raise RuntimeRefusal('candidate_bridge_cleanup_failed')

    def _serve(self):
        while not self.stopping.is_set() and time.monotonic() < self.deadline:
            try:
                channel, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with channel:
                try:
                    channel.settimeout(min(2, max(.01, self.deadline - time.monotonic())))
                    raw = bytearray()
                    while not raw.endswith(b'\n'):
                        block = channel.recv(65536)
                        if not block or len(raw) + len(block) > 65536:
                            raise RuntimeRefusal('candidate_request_limit')
                        raw.extend(block)
                    request = json.loads(raw)
                    if isinstance(request, dict) and set(request) == {'refusal'}:
                        if request['refusal'] not in {'unsupported_browser_origin', 'unsupported_browser_websocket',
                                                     'unsupported_browser_navigation', 'unsupported_browser_download',
                                                     'candidate_http_bridge_failed'}:
                            raise RuntimeRefusal('invalid_candidate_request')
                        raise RuntimeRefusal(request['refusal'])
                    if not isinstance(request, dict) or set(request) not in ({'argv', 'timeout_s'}, {'http', 'timeout_s'}):
                        raise RuntimeRefusal('invalid_candidate_request')
                    timeout = request['timeout_s']
                    # --- graded plain-command mode: begin candidate-timeout ---
                    # served: if type(timeout) is not int or not 1 <= timeout <= 60:
                    if type(timeout) is not int or not 1 <= timeout <= getattr(self, 'max_timeout_s', 60):
                    # --- graded plain-command mode: end candidate-timeout ---
                        raise RuntimeRefusal('invalid_candidate_request')
                    if 'http' in request:
                        observation = _http_request(request['http'])
                        if self.http_execute is None:
                            raise RuntimeRefusal('invalid_candidate_request')
                    else:
                        argv = request['argv']
                        if (not isinstance(argv, list) or not argv or len(argv) > 128
                                or any(not isinstance(a, str) or '\0' in a or len(a) > 16384 for a in argv)
                                or not argv[0]):
                            raise RuntimeRefusal('invalid_candidate_request')
                    if self.calls >= 128 or self.used >= self.cap:
                        raise RuntimeRefusal('candidate_observation_limit')
                    self.calls += 1
                    call_deadline = min(self.deadline, time.monotonic() + timeout)
                    if 'http' in request:
                        response = self.http_execute(observation, call_deadline, self.cap - self.used)
                        result, size = _http_response(response, self.cap - self.used)
                        self.used += size
                        self.http_observations += 1
                    else:
                        code, output = self.execute(argv, call_deadline, self.cap - self.used)
                        self.used += len(output)
                        if code and candidate_spawn_failure(output):
                            self.spawn_failure = True
                        result = {'returncode': code, 'output': base64.b64encode(output).decode()}
                except Exception as exc:
                    self.error = self.error or (str(exc) if isinstance(exc, RuntimeRefusal) else 'candidate_bridge_failed')
                    result = {'error': self.error}
                try:
                    channel.sendall(json.dumps(result).encode() + b'\n')
                except OSError:
                    self.error = self.error or 'candidate_bridge_disconnected'


_HTTP_HOP_HEADERS = {'host', 'connection', 'content-length', 'transfer-encoding', 'upgrade',
                     'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer'}


def _http_headers(headers, *, response=False):
    if not isinstance(headers, dict) or len(headers) > 64:
        raise RuntimeRefusal('invalid_candidate_request')
    total = 0
    for name, value in headers.items():
        if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]{1,128}", name)
                or name in _HTTP_HOP_HEADERS or not isinstance(value, str)):
            raise RuntimeRefusal('invalid_candidate_request')
        values = value.split('\n') if response and name == 'set-cookie' else [value]
        if any(any(ord(c) < 32 or ord(c) > 126 for c in part) for part in values):
            raise RuntimeRefusal('invalid_candidate_request')
        total += len(name) + len(value)
    if total > 16384:
        raise RuntimeRefusal('candidate_request_limit')
    return total


def _http_request(value):
    if not isinstance(value, dict) or set(value) != {'method', 'path', 'headers', 'body'}:
        raise RuntimeRefusal('invalid_candidate_request')
    path = value['path']
    if (value['method'] not in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}
            or not isinstance(path, str) or not path.startswith('/') or path.startswith('//')
            or len(path) > 8192 or any(ord(c) <= 32 or ord(c) > 126 or c in '\\#' for c in path)):
        raise RuntimeRefusal('invalid_candidate_request')
    _http_headers(value['headers'])
    try:
        body = base64.b64decode(value['body'], validate=True)
        if base64.b64encode(body).decode() != value['body']:
            raise ValueError()
    except (ValueError, TypeError):
        raise RuntimeRefusal('invalid_candidate_request') from None
    if len(body) > 32768:
        raise RuntimeRefusal('candidate_request_limit')
    return {**value, 'body': body}


def _http_response(value, cap):
    if (not isinstance(value, dict) or set(value) != {'status', 'headers', 'body'}
            or type(value['status']) is not int or not 200 <= value['status'] <= 599
            or not isinstance(value['body'], bytes)):
        raise RuntimeRefusal('candidate_http_response_invalid')
    size = len(value['body']) + _http_headers(value['headers'], response=True)
    if size > cap:
        raise RuntimeRefusal('candidate_observation_limit')
    if value['headers'].get('content-encoding', 'identity').lower() != 'identity':
        raise RuntimeRefusal('candidate_http_encoding_unsupported')
    return {'http': {**value, 'body': base64.b64encode(value['body']).decode()}}, size


def acceptance_projection(candidate, destination, cfg):
    """Only exact frozen client files enter the driver's import namespace."""
    files = cfg['acceptance_files']
    for name, expected in {**cfg['lock_files'], **files}.items():
        path = candidate / name
        if not path.is_file() or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeRefusal('acceptance_material_changed')
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        target.chmod(0o400)


def structured_test_argv(cfg, candidate, report_path, _pnpm=True):
    """Keep the client's named tests; force a supported harness and its reporter."""
    argv = list(cfg['argv'])
    profile = cfg['profile_id']
    if profile == 'linux-cargo-test-v1':
        return _cargo_structured_test_argv(cfg, candidate, report_path)
    if profile == 'linux-go-test-v1':
        return _go_structured_test_argv(cfg, candidate, report_path)
    if _pnpm and profile == 'linux-node-pnpm-test-v1':
        return _pnpm_structured_test_argv(cfg, candidate, report_path)
    if argv[:2] in (['npm', 'test'], ['npm', 'run']) or argv[0] == 'npx':
        if argv[:2] == ['npm', 'test']:
            extra = argv[2:]
        elif argv[:3] == ['npm', 'run', 'test']:
            extra = argv[3:]
        elif argv[:3] == ['npx', 'playwright', 'test']:
            extra = argv[3:]
            argv = ['playwright', 'test']
        elif profile == 'linux-node-pnpm-test-v1' and (
                argv[:3] in (['npx', 'vitest', 'run'], ['npx', 'tsc', '--noEmit'])
                or argv[:4] in (['npx', '--no-install', 'vitest', 'run'],
                                ['npx', '--no-install', 'tsc', '--noEmit'])
                or argv[:2] == ['npx', 'jest']
                or argv[:3] in (['npx', 'tsx', '--test'], ['npx', '--no-install', 'jest'])
                or argv[:4] == ['npx', '--no-install', 'tsx', '--test']):
            extra = []
        # --- graded plain-command mode: begin node-npx-argv ---
        elif profile == 'linux-node-test-v1' and (
                argv[:3] in (['npx', 'vitest', 'run'], ['npx', 'tsc', '--noEmit'])
                or argv[:4] in (['npx', '--no-install', 'vitest', 'run'],
                                ['npx', '--no-install', 'tsc', '--noEmit'])
                or argv[:2] == ['npx', 'jest']
                or argv[:3] in (['npx', 'tsx', '--test'], ['npx', '--no-install', 'jest'])
                or argv[:4] == ['npx', '--no-install', 'tsx', '--test']):
            extra = []
        # --- graded plain-command mode: end node-npx-argv ---
        else:
            raise RuntimeRefusal('unsupported_profile_command')
        if cfg['argv'][0] == 'npm':
            manifest = json.loads((candidate / 'package.json').read_bytes())
            script = manifest.get('scripts', {}).get('test')
            if not isinstance(script, str):
                raise RuntimeRefusal('test_script_required')
            if profile in {'linux-node-test-v1', 'linux-node-pnpm-test-v1'}:
                if re.search(r'&&|\|\||[;|&<>`\r\n]|\$\(|\$\{', script):
                    raise RuntimeRefusal('unsupported_profile_command')
                try:
                    argv = shlex.split(script)
                except ValueError:
                    raise RuntimeRefusal('unsupported_profile_command') from None
            else:
                argv = shlex.split(script)
        argv += extra[1:] if extra[:1] == ['--'] else extra
    # --- graded plain-command mode: begin pytest-argv ---
    # served: if profile in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'} and argv[:3] == ['/work/.venv/bin/python', '-m', 'pytest']:
    if profile in _PYTEST_PROFILE_IDS and argv[:3] == ['/work/.venv/bin/python', '-m', 'pytest']:
    # --- graded plain-command mode: end pytest-argv ---
        args = argv[3:]
        selectors = []
        i = 0
        while i < len(args):
            arg = args[i]
            if args[i:i + 2] == ['-p', 'no:cacheprovider']:
                i += 2
                continue
            if arg in {'-q', '-v', '-x', '--disable-warnings', '--tb=short', '--tb=long', '--tb=line'}:
                i += 1
                continue
            if arg.startswith('-'):
                raise RuntimeRefusal('unsupported_pytest_option')
            selectors.append(arg)
            i += 1
        return ['/work/.venv/bin/python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider',
                '--junitxml=' + report_path, '-o', 'junit_family=xunit2'] + _test_paths(selectors), 'junit-file'
    if profile in {'linux-node-test-v1', 'linux-node-pnpm-test-v1'} and argv[:2] == ['node', '--test']:
        return ['node', '--test', '--test-reporter=junit'] + _test_paths(argv[2:]), 'node-junit'
    if profile == 'linux-node-pnpm-test-v1':
        vitest_prefixes = (
            ['vitest', 'run'], ['npx', 'vitest', 'run'],
            ['npx', '--no-install', 'vitest', 'run'],
            ['./node_modules/.bin/vitest', 'run'],
            ['node', 'node_modules/vitest/vitest.mjs', 'run'],
        )
        selectors = None
        for prefix in vitest_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                break
        if selectors is not None:
            safe_flags = {'--silent', '--bail', '--run'}
            if any(arg.startswith('-') and arg not in safe_flags for arg in selectors):
                raise RuntimeRefusal('unsupported_vitest_option')
            selectors = [arg for arg in selectors if arg not in safe_flags]
            return ['node', 'node_modules/vitest/vitest.mjs', 'run', '--reporter=junit',
                    '--outputFile=' + report_path] + _test_paths(selectors), 'vitest-junit'
        tsc_prefixes = (
            ['tsc', '--noEmit'], ['npx', 'tsc', '--noEmit'],
            ['npx', '--no-install', 'tsc', '--noEmit'],
            ['./node_modules/.bin/tsc', '--noEmit'],
            ['node', 'node_modules/typescript/bin/tsc', '--noEmit'],
        )
        for prefix in tsc_prefixes:
            if argv[:len(prefix)] == prefix:
                args = argv[len(prefix):]
                if not args:
                    project = []
                elif (len(args) == 2 and args[0] in {'-p', '--project'}
                      and args[1] and not args[1].startswith(('/', '~', '-'))
                      and '\\' not in args[1]
                      and '..' not in args[1].split('/')):
                    project = args
                else:
                    raise RuntimeRefusal('unsupported_tsc_option')
                return ['node', 'node_modules/typescript/bin/tsc', '--noEmit',
                        '--pretty', 'false', *project], 'tsc-noemit'
        jest_prefixes = (
            ['jest'], ['npx', 'jest'], ['npx', '--no-install', 'jest'],
            ['./node_modules/.bin/jest'], ['node_modules/.bin/jest'],
            ['node', 'node_modules/jest/bin/jest.js'],
        )
        for prefix in jest_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                if any(arg.startswith('-') for arg in selectors):
                    raise RuntimeRefusal('unsupported_jest_option')
                return ['node', 'node_modules/jest/bin/jest.js', '--json',
                        '--outputFile=' + report_path, '--runInBand'] + _test_paths(selectors), 'jest-json'
        tsx_prefixes = (
            ['tsx', '--test'], ['npx', 'tsx', '--test'],
            ['npx', '--no-install', 'tsx', '--test'],
            ['node', '--import', 'tsx', '--test'],
        )
        for prefix in tsx_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                if any(arg.startswith('-') for arg in selectors):
                    raise RuntimeRefusal('unsupported_tsx_option')
                return ['node', '--import', 'tsx', '--test', '--test-reporter=junit'] + _test_paths(selectors), 'node-junit'
    # --- graded plain-command mode: begin node-argv ---
    if profile == 'linux-node-test-v1':
        vitest_prefixes = (
            ['vitest', 'run'], ['npx', 'vitest', 'run'],
            ['npx', '--no-install', 'vitest', 'run'],
            ['./node_modules/.bin/vitest', 'run'],
            ['node', 'node_modules/vitest/vitest.mjs', 'run'],
        )
        selectors = None
        for prefix in vitest_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                break
        if selectors is not None:
            safe_flags = {'--silent', '--bail', '--run'}
            if any(arg.startswith('-') and arg not in safe_flags for arg in selectors):
                raise RuntimeRefusal('unsupported_vitest_option')
            selectors = [arg for arg in selectors if arg not in safe_flags]
            return ['node', 'node_modules/vitest/vitest.mjs', 'run', '--reporter=junit',
                    '--outputFile=' + report_path] + _test_paths(selectors), 'vitest-junit'
        tsc_prefixes = (
            ['tsc', '--noEmit'], ['npx', 'tsc', '--noEmit'],
            ['npx', '--no-install', 'tsc', '--noEmit'],
            ['./node_modules/.bin/tsc', '--noEmit'],
            ['node', 'node_modules/typescript/bin/tsc', '--noEmit'],
        )
        for prefix in tsc_prefixes:
            if argv[:len(prefix)] == prefix:
                args = argv[len(prefix):]
                if not args:
                    project = []
                elif (len(args) == 2 and args[0] in {'-p', '--project'}
                      and args[1] and not args[1].startswith(('/', '~', '-'))
                      and '\\' not in args[1]
                      and '..' not in args[1].split('/')):
                    project = args
                else:
                    raise RuntimeRefusal('unsupported_tsc_option')
                return ['node', 'node_modules/typescript/bin/tsc', '--noEmit',
                        '--pretty', 'false', *project], 'tsc-noemit'
        jest_prefixes = (
            ['jest'], ['npx', 'jest'], ['npx', '--no-install', 'jest'],
            ['./node_modules/.bin/jest'], ['node_modules/.bin/jest'],
            ['node', 'node_modules/jest/bin/jest.js'],
        )
        for prefix in jest_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                if any(arg.startswith('-') for arg in selectors):
                    raise RuntimeRefusal('unsupported_jest_option')
                return ['node', 'node_modules/jest/bin/jest.js', '--json',
                        '--outputFile=' + report_path, '--runInBand'] + _test_paths(selectors), 'jest-json'
        tsx_prefixes = (
            ['tsx', '--test'], ['npx', 'tsx', '--test'],
            ['npx', '--no-install', 'tsx', '--test'],
            ['node', '--import', 'tsx', '--test'],
        )
        for prefix in tsx_prefixes:
            if argv[:len(prefix)] == prefix:
                selectors = argv[len(prefix):]
                if any(arg.startswith('-') for arg in selectors):
                    raise RuntimeRefusal('unsupported_tsx_option')
                return ['node', '--import', 'tsx', '--test', '--test-reporter=junit'] + _test_paths(selectors), 'node-junit'
    # --- graded plain-command mode: end node-argv ---
    if profile in {'linux-node-browser-v1', 'linux-node-browser-http-v1'}:
        if argv[:2] == ['playwright', 'test']:
            args = argv[2:]
        elif argv[:3] == ['node', 'node_modules/@playwright/test/cli.js', 'test']:
            args = argv[3:]
        else:
            raise RuntimeRefusal('unsupported_profile_command')
        fixed = ['node', 'node_modules/@playwright/test/cli.js', 'test', '--reporter=json', '--retries=0']
        if profile == 'linux-node-browser-http-v1':
            fixed += ['--workers=1']
        return fixed + _test_paths(args), 'playwright-json'
    raise RuntimeRefusal('structured_test_harness_required')


def _test_paths(args):
    # --- graded plain-command mode: begin node-test-paths ---
    # served: if not args or any(not isinstance(a, str) or a.startswith(('-', '/', '~'))
    if not args or any(not isinstance(a, str) or not a or a.startswith(('-', '/', '~'))
    # --- graded plain-command mode: end node-test-paths ---
                       or '..' in a.split('/') or a in {';', '&&', '|', '&'} for a in args):
        raise RuntimeRefusal('explicit_test_paths_required')
    return args


def structured_result(kind, raw):
    """Return pass/assertion/setup from actual case records; ignore captured output."""
    # --- graded plain-command mode: begin node-result-kind ---
    # served: if kind in {'junit-file', 'node-junit', 'vitest-junit'}:
    if kind in {'junit-file', 'node-junit', 'vitest-junit'}:
    # --- graded plain-command mode: end node-result-kind ---
        if b'<!DOCTYPE' in raw or b'<!ENTITY' in raw:
            return 'setup'
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            return 'setup'
        cases = list(root.iter('testcase'))
        # --- graded plain-command mode: begin junit-skips ---
        # served: if not cases or list(root.iter('error')):
            # served: return 'setup'
        # served: if kind in {'junit-file', 'node-junit'} and list(root.iter('skipped')):
            # served: return 'setup'
        # served: executed = [c for c in cases if c.find('skipped') is None]
        # served: if not executed:
            # served: return 'setup'
        if not cases or list(root.iter('error')):
            return 'setup'
        if kind == 'node-junit' and list(root.iter('skipped')):
            return 'setup'
        executed = [c for c in cases if c.find('skipped') is None]
        if not executed:
            return 'setup'
        # --- graded plain-command mode: end junit-skips ---
        failures = list(root.iter('failure'))
        if failures:
            if kind == 'junit-file':
                # --- graded plain-command mode: begin junit-failures ---
                # served: genuine = all(f.get('message', '').startswith(('assert ', 'AssertionError')) for f in failures)
                genuine = all(f.get('message', '').startswith(('assert ', 'AssertionError', 'Failed: '))
                              or f.get('message') == 'Failed' for f in failures)
                # --- graded plain-command mode: end junit-failures ---
            # --- graded plain-command mode: begin node-failure-classification ---
            # served: elif kind == 'vitest-junit':
            # served:     genuine = True
            # served: else:
            # served:     genuine = all('ERR_ASSERTION' in ''.join(f.itertext()) for f in failures)
            else:
                genuine = True
            # --- graded plain-command mode: end node-failure-classification ---
            return 'assertion' if genuine else 'setup'
        return 'pass' if any(c.find('skipped') is None for c in cases) else 'setup'
    # --- graded plain-command mode: begin node-tsc-results ---
    # served: if kind == 'tsc-noemit':
    # served:     try:
    # served:         text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    # served:         if not isinstance(text, str):
    # served:             return 'setup'
    # served:         payload = json.loads(text)
    # served:     except (ValueError, TypeError, UnicodeError):
    # served:         payload = None
    # served:     if isinstance(payload, dict):
    # served:         if (not {'returncode', 'stdout', 'stderr'} <= set(payload)
    # served:                 or type(payload.get('returncode')) is not int
    # served:                 or not isinstance(payload.get('stdout'), str)
    # served:                 or not isinstance(payload.get('stderr'), str)):
    # served:             return 'setup'
    # served:         output = re.sub(r'\x1b\[[0-9;]*m', '', payload['stdout'] + '\n' + payload['stderr'])
    # served:         if payload['returncode'] == 0:
    # served:             return 'pass' if not re.search(r'\berror TS\d+:', output) else 'setup'
    # served:         if payload['returncode'] not in {1, 2}:
    # served:             return 'setup'
    # served:         text = output
    # served:     else:
    # served:         text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    # served:     text = re.sub(r'\x1b\[[0-9;]*m', '', text)
    # served:     diagnostics = re.search(r'\berror TS\d+:', text) is not None
    # served:     fatal = re.search(r'\bTS(?:5058|5083|6053)\b|Cannot find module|ENOENT', text) is not None
    # served:     if fatal:
    # served:         return 'setup'
    # served:     return 'assertion' if diagnostics else 'pass'
    if kind == 'tsc-noemit':
        try:
            payload = json.loads(raw)
            if (not isinstance(payload, dict)
                    or not {'returncode', 'stdout', 'stderr'} <= set(payload)
                    or type(payload['returncode']) is not int
                    or not isinstance(payload['stdout'], str)
                    or not isinstance(payload['stderr'], str)):
                return 'setup'
            output = re.sub(r'\x1b\[[0-9;]*m', '', payload['stdout'] + '\n' + payload['stderr'])
            diagnostics = bool(re.search(r'\berror TS\d+:', output))
            fatal = bool(re.search(r'\bTS(?:5058|5083|6053)\b|Cannot find module|ENOENT', output))
            if payload['returncode'] == 0:
                return 'pass' if not diagnostics else 'setup'
            return ('assertion' if payload['returncode'] in {1, 2}
                    and diagnostics and not fatal else 'setup')
        except (ValueError, TypeError, AttributeError):
            return 'setup'
    # --- graded plain-command mode: end node-tsc-results ---
    if kind == 'jest-json':
        try:
            report = json.loads(raw)
            if not isinstance(report, dict):
                return 'setup'
            suites = report.get('testResults')
            if not isinstance(suites, list) or not suites:
                return 'setup'
            assertions = []
            for suite in suites:
                if not isinstance(suite, dict) or not isinstance(suite.get('assertionResults'), list):
                    return 'setup'
                assertions.extend(suite['assertionResults'])
            statuses = [row.get('status') for row in assertions if isinstance(row, dict)]
            if (not assertions or len(statuses) != len(assertions)
                    or any(status not in {'passed', 'failed', 'pending', 'todo', 'disabled'}
                           for status in statuses)):
                return 'setup'
            if 'failed' in statuses:
                return 'assertion'
            return 'pass' if 'passed' in statuses else 'setup'
        except (ValueError, TypeError, AttributeError):
            return 'setup'
    if kind == 'playwright-json':
        try:
            report = json.loads(raw)
            if not isinstance(report, dict) or report.get('errors'):
                return 'setup'
            tests = []
            def visit(suite):
                for spec in suite.get('specs', []):
                    tests.extend(spec.get('tests', []))
                for child in suite.get('suites', []):
                    visit(child)
            for suite in report.get('suites', []):
                visit(suite)
            results = [r for t in tests for r in t.get('results', [])]
            if not results or any(r.get('status') not in {'passed', 'failed'} for r in results):
                return 'setup'
            failed = [r for r in results if r.get('status') != 'passed' and r.get('status') != 'skipped']
            if not failed:
                return 'pass'
            for result in failed:
                message = result.get('error', {}).get('message', '')
                message = re.sub(r'\x1b\[[0-9;]*m', '', message)
                if result.get('status') != 'failed' or not message.startswith('Error: expect(') or not result.get('error', {}).get('location'):
                    return 'setup'
            return 'assertion'
        except (ValueError, AttributeError, TypeError):
            return 'setup'
    if kind == 'cargo-json':
        return _cargo_structured_result(raw)
    if kind == 'go-json':
        return _go_structured_result(raw)
    return 'setup'


def dependency_spec(profile_id, locks):
    """Closed artifact declarations. No resolver, scripts, URLs or config from a project."""
    if profile_id == 'linux-cargo-test-v1':
        return _cargo_dependency_spec(locks)
    if profile_id == 'linux-go-test-v1':
        return _go_dependency_spec(locks)
    if profile_id == 'linux-node-pnpm-test-v1':
        return _pnpm_dependency_spec(locks)
    if profile_id == 'linux-python-stdlib-v1':
        if locks:
            raise RuntimeRefusal('unexpected_dependency_locks')
        return [], None
    # --- graded plain-command mode: begin pytest-dependencies ---
    # served: if profile_id in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'}:
    if profile_id in _PYTEST_PROFILE_IDS:
    # --- graded plain-command mode: end pytest-dependencies ---
        pins = []
        for line in locks['requirements.lock'].decode('utf-8').splitlines():
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*) ((?:--hash=sha256:[0-9a-f]{64})(?: --hash=sha256:[0-9a-f]{64})*)', line)
            if not match:
                raise RuntimeRefusal('unsupported_python_lock')
            name, version, hashes = match.groups()
            pins.append({'name': name, 'version': version, 'hashes': [h.split(':')[1] for h in hashes.split()]})
        if not pins or len(pins) > 512 or not any(p['name'].lower() == 'pytest' for p in pins):
            raise RuntimeRefusal('pytest_lock_required')
        return pins, None
    if profile_id not in {'linux-node-test-v1', 'linux-node-browser-v1', 'linux-node-browser-http-v1'}:
        raise RuntimeRefusal('unsupported_runtime_profile')
    lock, manifest = json.loads(locks['package-lock.json']), json.loads(locks['package.json'])
    if (not isinstance(lock, dict) or type(lock.get('lockfileVersion')) is not int
            or lock['lockfileVersion'] != 3 or not isinstance(lock.get('packages'), dict)
            or '' not in lock['packages'] or len(lock['packages']) > 4096 or not isinstance(manifest, dict)):
        raise RuntimeRefusal('unsupported_node_lock')
    clean_manifest = {k: manifest[k] for k in ('name', 'version', 'private') if k in manifest}
    for group in ('dependencies', 'devDependencies', 'optionalDependencies'):
        deps = manifest.get(group, {})
        if not isinstance(deps, dict) or any(not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) for version in deps.values()):
            raise RuntimeRefusal('node_direct_dependencies_must_be_pinned')
        if deps != lock['packages'][''].get(group, {}):
            raise RuntimeRefusal('node_manifest_lock_mismatch')
        if deps:
            clean_manifest[group] = deps
    artifacts = []
    for name, package in lock['packages'].items():
        if not isinstance(package, dict) or package.get('link'):
            raise RuntimeRefusal('unsupported_node_lock')
        if not name:
            continue
        url = urlsplit(str(package.get('resolved', '')))
        integrity = str(package.get('integrity', ''))
        if (url.scheme != 'https' or url.hostname != 'registry.npmjs.org' or url.username or url.password
                or url.port is not None or url.fragment or url.query
                or not re.fullmatch(r'sha(?:256|512)-[A-Za-z0-9+/]+={0,2}', integrity)):
            raise RuntimeRefusal('unsupported_node_registry_or_integrity')
        algo, encoded = integrity.split('-', 1)
        expected = base64.b64decode(encoded, validate=True)
        if len(expected) != hashlib.new(algo).digest_size:
            raise RuntimeRefusal('invalid_dependency_integrity')
        artifacts.append({'url': package['resolved'], 'algorithm': algo, 'digest': expected.hex()})
    return artifacts, clean_manifest


# Dependency download resilience. Measured on a Phala TDX CVM (2026-10-11,
# coordination/protected_u6_live_gates_2026_10_11.md): ~38 downloads, each on a fresh
# TLS connection, succeeded; the next handshake hung to the 20 s operation timeout,
# once per run. One kept-alive connection per host removes the ~120 fresh handshakes a
# 61-pin lock used to open. A request that still fails is retried on a new connection:
# 3 attempts = the original, a reconnect for the one measured hang, and one more for an
# independent transient. Every attempt keeps the existing min(20 s, remaining)
# operation timeout; backoff 1 s then 2 s adds 3 s at most, under one 20 s timeout, and
# the verification deadline still bounds the whole fetch.
_DOWNLOAD_TIMEOUT_S = 20
_DOWNLOAD_ATTEMPTS = 3
_DOWNLOAD_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_DOWNLOAD_TRANSIENT = (OSError, http.client.HTTPException)  # includes timeouts and ssl.SSLError


class _TransientDownload(Exception):
    pass


class _DeadlineSocket:
    """Arm every send and receive with min(20 s, time left) so the verification
    deadline bounds header and body reads absolutely, not per inactivity gap."""

    def __init__(self, sock):
        self.sock, self.deadline = sock, None
        self.readers, self.closing = 0, False

    def arm(self):
        self.sock.settimeout(min(_DOWNLOAD_TIMEOUT_S, _remaining(self.deadline)))

    def sendall(self, data):
        self.arm()
        return self.sock.sendall(data)

    def makefile(self, mode='rb', *args, **kwargs):
        if mode != 'rb':
            raise ValueError('unsupported_socket_mode')
        self.readers += 1
        return io.BufferedReader(_DeadlineReader(self))

    def close(self):
        # Like socket.makefile: an open response body keeps the socket readable.
        self.closing = True
        if not self.readers:
            self.sock.close()

    def release(self):
        self.readers -= 1
        if self.closing and not self.readers:
            self.sock.close()


class _DeadlineReader(io.RawIOBase):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner

    def readable(self):
        return True

    def readinto(self, buffer):
        self.owner.arm()
        return self.owner.sock.recv_into(buffer)

    def close(self):
        if not self.closed:
            self.owner.release()
        super().close()


class _DownloadSession:
    """At most one open connection per host, pinned to an address validated at connect."""

    def __init__(self):
        self.connections = {}

    def close(self):
        for connection in self.connections.values():
            connection.close()
        self.connections.clear()

    def discard(self, host):
        connection = self.connections.pop(host, None)
        if connection is not None:
            connection.close()

    def connection(self, host, deadline):
        connection = self.connections.get(host)
        if connection is not None:
            return connection
        timeout = min(_DOWNLOAD_TIMEOUT_S, _remaining(deadline))
        # --- graded plain-command mode: begin nitro-gate ---
        # Nitro: only the measured gate (N7a's numeric http://host:port) reaches a package host. The
        # stdlib tunnel sends CONNECT host:443 and verifies TLS for host end to end; no package DNS,
        # address check or direct dial here, and no direct fallback after any refusal or failure.
        gate = os.environ.get('ORMAS_NITRO_GATE_URL')
        if gate is not None:
            try:
                parsed = urlsplit(gate)
                gate_host, gate_port = parsed.hostname, parsed.port
                valid = (not any(char.isspace() for char in gate) and parsed.scheme == 'http'
                         and not (parsed.path or parsed.query or parsed.fragment)
                         and parsed.username is None and parsed.password is None
                         and isinstance(gate_host, str) and '%' not in gate_host and gate_port is not None)
                if valid:
                    ipaddress.ip_address(gate_host)
            except ValueError:
                valid = False
            if not valid:
                raise RuntimeRefusal('dependency_download_gate_refused')
            connection = http.client.HTTPSConnection(gate_host, gate_port, timeout=timeout,
                                                     context=ssl.create_default_context())
            try:
                connection.set_tunnel(host, 443)
                connection.connect()
                connection.sock = _DeadlineSocket(connection.sock)
            except BaseException:
                connection.close()
                raise
            self.connections[host] = connection
            return connection
        # --- graded plain-command mode: end nitro-gate ---
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = [row[4][0] for row in addresses]
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
            raise RuntimeRefusal('dependency_download_private_address')
        raw_socket = socket.create_connection((ips[0], 443), timeout=timeout)
        try:
            tls_socket = ssl.create_default_context().wrap_socket(raw_socket, server_hostname=host)
        except BaseException:
            raw_socket.close()
            raise
        connection = http.client.HTTPSConnection(host, timeout=timeout, context=ssl.create_default_context())
        connection.sock = _DeadlineSocket(tls_socket)
        self.connections[host] = connection
        return connection


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeRefusal('verification_timeout')
    return remaining


def _download_redirect_allowed(parsed, prefixes):
    """Match an off-host redirect using only the literal outbound URL path."""
    path = parsed.path
    segments = path.split('/')[1:] if path.startswith('/') else path.split('/')
    if ('\\' in path or re.search(r'%(?:25|2e|2f|5c)', path, re.IGNORECASE)
            or any(part in ('', '.', '..') for part in segments)):
        return False
    return any(parsed.hostname == host and path.startswith(prefix) and path[len(prefix):]
               for host, prefix in prefixes)


def _download(url, destination, *, hosts, deadline, budget, redirects=3, session=None,
              redirect_allowed_prefixes=(), _redirect_host=None):
    """HTTPS only; pin validated public IPs to the actual TLS connection.

    Ignore proxy/environment configuration. Redirects must satisfy the same host,
    port and address rules unless an explicit redirect prefix admits that hop.
    A DNS rebinding cannot change the connected address. Connect, TLS, read and
    transient HTTP failures retry on a fresh connection and finally refuse as
    ``dependency_download_unavailable``.
    """
    if session is None:
        session = _DownloadSession()
        try:
            return _download(url, destination, hosts=hosts, deadline=deadline, budget=budget,
                             redirects=redirects, session=session,
                             redirect_allowed_prefixes=redirect_allowed_prefixes,
                             _redirect_host=_redirect_host)
        finally:
            session.close()
    parsed = urlsplit(url)
    allowed_host = parsed.hostname in hosts or (
        _redirect_host is not None and parsed.hostname == _redirect_host)
    if (parsed.scheme != 'https' or not allowed_host
            or parsed.username is not None or parsed.password is not None
            or parsed.port not in (None, 443) or parsed.fragment):
        raise RuntimeRefusal('dependency_download_destination_refused')
    for attempt in range(1, _DOWNLOAD_ATTEMPTS + 1):
        _remaining(deadline)
        try:
            location = _download_once(parsed, destination, session=session, deadline=deadline, budget=budget)
        except (_TransientDownload, *_DOWNLOAD_TRANSIENT):
            session.discard(parsed.hostname)
            destination.unlink(missing_ok=True)
            if attempt == _DOWNLOAD_ATTEMPTS:
                raise RuntimeRefusal('dependency_download_unavailable') from None
            time.sleep(min(2 ** (attempt - 1), _remaining(deadline)))
            continue
        if isinstance(location, int):
            return location
        if redirects <= 0 or not location:
            raise RuntimeRefusal('dependency_download_redirect_refused')
        redirect_url = urljoin(url, location)
        redirected = urlsplit(redirect_url)
        redirect_host = None
        if redirected.hostname not in hosts:
            if not _download_redirect_allowed(redirected, redirect_allowed_prefixes):
                raise RuntimeRefusal('dependency_download_destination_refused')
            redirect_host = redirected.hostname
        return _download(redirect_url, destination, hosts=hosts, deadline=deadline,
                         budget=budget, redirects=redirects - 1, session=session,
                         redirect_allowed_prefixes=redirect_allowed_prefixes,
                         _redirect_host=redirect_host)


def _download_once(parsed, destination, *, session, deadline, budget):
    """Byte count on 200, the Location string on a redirect; raise otherwise."""
    connection = session.connection(parsed.hostname, deadline)
    connection.sock.deadline = deadline
    connection.request('GET', parsed.path + ('?' + parsed.query if parsed.query else ''),
                       headers={'User-Agent': 'Ormas-public-runtime/1'})
    response = connection.getresponse()
    if response.status in (301, 302, 303, 307, 308):
        session.discard(parsed.hostname)
        return response.getheader('Location') or ''
    if response.status in _DOWNLOAD_RETRY_STATUS:
        raise _TransientDownload()
    if response.status != 200:
        session.discard(parsed.hostname)
        raise RuntimeRefusal('dependency_download_unavailable')
    count = 0
    with destination.open('xb') as stream:
        while True:
            _remaining(deadline)
            chunk = response.read(65536)
            if not chunk:
                break
            count += len(chunk)
            if count > budget:
                raise RuntimeRefusal('dependency_download_byte_limit')
            stream.write(chunk)
    if response.length:
        # EOF before the declared Content-Length: a truncated transfer, not a file.
        raise _TransientDownload()
    if response.will_close:
        session.discard(parsed.hostname)
    return count


# Cross-job public-wheel cache. Hosts normally point this at
# $HOME/.cache/ormas/verifier-packages. Unset or empty keeps the old network path.
_PACKAGE_CACHE_ENV = 'ORMAS_VERIFIER_PACKAGE_CACHE'
_PACKAGE_CACHE_MANIFEST = 'wheels.json'
_PACKAGE_CACHE_UNSET = object()


class _CacheInvalid(Exception):
    pass


def _cache_directory(path, *, create):
    try:
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            return False
        if create:
            path.chmod(0o700)
            info = path.lstat()
        return stat.S_IMODE(info.st_mode) == 0o700
    except OSError:
        return False


def _package_cache_dir(candidate, artifacts, mounted=()):
    configured = os.environ.get(_PACKAGE_CACHE_ENV)
    if not configured:
        return None
    try:
        root = Path(configured).expanduser()
        if not root.is_absolute():
            return None
        root = Path(os.path.abspath(str(root)))
        current = Path(root.anchor)
        for part in root.parts[1:]:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode):
                return None
        root = Path(os.path.realpath(str(root)))
        for job_path in (candidate, artifacts, *mounted):
            if job_path is None:
                continue
            job = Path(os.path.realpath(str(job_path)))
            if root == job or root in job.parents or job in root.parents:
                return None
        return root if _cache_directory(root, create=True) else None
    except (OSError, RuntimeError, ValueError):
        return None


def _cache_pin_dir(root, pin):
    key = hashlib.sha256((pin['name'] + '\0' + pin['version']).encode('utf-8')).hexdigest()
    return root / key


def _open_cache_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise _CacheInvalid()
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise _CacheInvalid()
        stream = os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise
    return stream


def _discard_cache_file(path):
    try:
        path.unlink()
    except OSError:
        pass


def _read_cache_manifest(pin_dir, pin):
    with _open_cache_file(pin_dir / _PACKAGE_CACHE_MANIFEST) as stream:
        document = json.load(stream)
    if (not isinstance(document, dict) or document.get('name') != pin['name']
            or document.get('version') != pin['version']
            or not isinstance(document.get('wheels'), list) or not document['wheels']):
        raise _CacheInvalid()
    records = []
    for entry in document['wheels']:
        if not isinstance(entry, dict):
            raise _CacheInvalid()
        name, digest = entry.get('filename'), entry.get('sha256')
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.+!-]+\.whl', name)
                or digest not in pin['hashes'] or name in {record[0] for record in records}):
            raise _CacheInvalid()
        records.append((name, digest))
    return records


def _copy_cached_wheel(source, target, digest, budget):
    temporary = None
    try:
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise _CacheInvalid()
        with _open_cache_file(source) as stream:
            if target.exists():
                output = None
            else:
                fd, temporary = tempfile.mkstemp(prefix='.ormas-cache-', dir=target.parent)
                output = os.fdopen(fd, 'wb')
            try:
                hasher, count = hashlib.sha256(), 0
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > budget:
                        raise _CacheInvalid()
                    hasher.update(chunk)
                    if output is not None:
                        output.write(chunk)
            finally:
                if output is not None:
                    output.close()
        if hasher.hexdigest() != digest:
            raise _CacheInvalid()
        if temporary is not None:
            os.replace(temporary, target)
            temporary = None
        return count
    except BaseException:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise


def _restore_cached_wheels(root, pin, artifacts, budget):
    if root is None:
        return None
    pin_dir = _cache_pin_dir(root, pin)
    if not _cache_directory(pin_dir, create=False):
        return None
    manifest = pin_dir / _PACKAGE_CACHE_MANIFEST
    try:
        records = _read_cache_manifest(pin_dir, pin)
    except (OSError, ValueError, RecursionError, MemoryError, _CacheInvalid):
        _discard_cache_file(manifest)
        return None
    created, restored = [], []
    for name, digest in records:
        target = artifacts / name
        was_present = target.exists()
        try:
            size = _copy_cached_wheel(pin_dir / name, target, digest, budget)
        except (OSError, _CacheInvalid):
            _discard_cache_file(pin_dir / name)
            _discard_cache_file(manifest)
            for path in created:
                path.unlink(missing_ok=True)
            return None
        if not was_present:
            created.append(target)
        restored.append((name, digest, size))
        budget -= size
    return restored


def _sync_cache_directory(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
                     | getattr(os, 'O_NOFOLLOW', 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _atomic_cache_write(target, *, source=None, data=None, digest=None):
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix='.tmp-', dir=target.parent)
        with os.fdopen(fd, 'wb') as output:
            stream = source.open('rb') if source is not None else io.BytesIO(data)
            try:
                hasher = hashlib.sha256()
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    output.write(chunk)
            finally:
                if source is not None:
                    stream.close()
            if digest is not None and hasher.hexdigest() != digest:
                raise _CacheInvalid()
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
        temporary = None
        _sync_cache_directory(target.parent)
    except BaseException:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise


def _store_cached_wheels(root, pin, artifacts, records):
    if root is None:
        return
    pin_dir = _cache_pin_dir(root, pin)
    if not _cache_directory(pin_dir, create=True):
        return
    manifest = pin_dir / _PACKAGE_CACHE_MANIFEST
    try:
        unique = {}
        for name, digest in records:
            unique.setdefault(name, digest)
        for name, digest in unique.items():
            _atomic_cache_write(pin_dir / name, source=artifacts / name, digest=digest)
        document = {'name': pin['name'], 'version': pin['version'], 'wheels': [
            {'filename': name, 'sha256': digest} for name, digest in unique.items()]}
        _atomic_cache_write(manifest, data=json.dumps(document, sort_keys=True).encode('utf-8'))
    except (OSError, _CacheInvalid):
        _discard_cache_file(manifest)


def fetch_dependencies(cfg, candidate, artifacts, deadline, mounted=()):
    raw_locks = {name: (candidate / name).read_bytes() for name in cfg['lock_files']}
    spec, clean_manifest = dependency_spec(cfg['profile_id'], raw_locks)
    budget = min(1024 * 1024 * 1024, cfg['limits']['disk_mib'] * 1024 * 1024 // 4)
    cache_dir = _package_cache_dir(candidate, artifacts, mounted)
    session = _DownloadSession()
    extraction = _ExtractionBudget(cfg)
    try:
        return _fetch_dependencies(cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session,
                                   cache_dir, candidate=candidate, extraction=extraction)
    finally:
        session.close()


def _fetch_dependencies(cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session,
                        cache_dir=_PACKAGE_CACHE_UNSET, candidate=None, extraction=None):
    extraction = extraction if extraction is not None else _ExtractionBudget(cfg)
    used = 0
    if cache_dir is _PACKAGE_CACHE_UNSET:
        cache_dir = _package_cache_dir(None, artifacts)
    if cfg['profile_id'] == 'linux-cargo-test-v1':
        return _cargo_fetch_dependencies(
            cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session,
            candidate=candidate, extraction=extraction)
    if cfg['profile_id'] == 'linux-go-test-v1':
        return _go_fetch_dependencies(
            cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session,
            extraction=extraction)
    if cfg['profile_id'] == 'linux-node-pnpm-test-v1':
        return _pnpm_fetch_dependencies(
            cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session,
            extraction=extraction)
    # --- graded plain-command mode: begin pytest-downloads ---
    # served: if cfg['profile_id'] in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'}:
    if cfg['profile_id'] in _PYTEST_PROFILE_IDS:
    # --- graded plain-command mode: end pytest-downloads ---
        for index, pin in enumerate(spec):
            cached = _restore_cached_wheels(cache_dir, pin, artifacts, budget - used)
            if cached is not None:
                # A complete, validated manifest replaces the metadata request.
                used += sum(size for _, _, size in cached)
                continue
            metadata = artifacts / ('metadata-' + str(index) + '.json')
            used += _download('https://pypi.org/pypi/' + quote(pin['name'], safe='') + '/' + quote(pin['version'], safe='') + '/json',
                              metadata, hosts={'pypi.org'}, deadline=deadline, budget=min(4 * 1024 * 1024, budget - used), session=session)
            document = json.loads(metadata.read_bytes())
            wheels = [entry for entry in document.get('urls', []) if isinstance(entry, dict)
                      and entry.get('packagetype') == 'bdist_wheel' and entry.get('digests', {}).get('sha256') in pin['hashes']]
            if not wheels:
                raise RuntimeRefusal('locked_wheel_unavailable')
            records = []
            for entry in wheels:
                name = entry.get('filename', '')
                if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.+!-]+\.whl', name):
                    raise RuntimeRefusal('invalid_wheel_name')
                target = artifacts / name
                digest = entry['digests']['sha256']
                records.append((name, digest))
                if target.exists():
                    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                        raise RuntimeRefusal('dependency_integrity_failed')
                    continue
                used += _download(entry['url'], target, hosts={'files.pythonhosted.org'}, deadline=deadline, budget=budget - used, session=session)
                if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                    raise RuntimeRefusal('dependency_integrity_failed')
            metadata.unlink()
            # The manifest is renamed last: readers never mistake a partial fill for a hit.
            _store_cached_wheels(cache_dir, pin, artifacts, records)
    elif clean_manifest is not None:
        for index, artifact in enumerate(spec):
            target = artifacts / (str(index) + '.tgz')
            used += _download(artifact['url'], target, hosts={'registry.npmjs.org'}, deadline=deadline, budget=budget - used, session=session)
            if hashlib.new(artifact['algorithm'], target.read_bytes()).hexdigest() != artifact['digest']:
                raise RuntimeRefusal('dependency_integrity_failed')
        (artifacts / 'npmrc-user').touch()
        (artifacts / 'npmrc-global').touch()
        (artifacts / 'package.json').write_text(json.dumps(clean_manifest))
        (artifacts / 'package-lock.json').write_bytes(raw_locks['package-lock.json'])
    return used


def installer_argv(profile_id):
    if profile_id == 'linux-python-stdlib-v1':
        return []
    if profile_id == 'linux-cargo-test-v1':
        return ['/bin/sh', '-c', 'rm -rf /work/.ormas-cargo-vendor /work/.ormas-cargo-driver /work/.cargo /tmp/ormas-cargo-home /tmp/ormas-cargo-target && mkdir -p /work/.ormas-cargo-vendor /work/.cargo /tmp/ormas-cargo-home /tmp/ormas-cargo-target && cp -R /artifacts/cargo-vendor/. /work/.ormas-cargo-vendor/ && cp /artifacts/cargo_config.toml /work/.cargo/config.toml && rustc --edition=2021 -C opt-level=2 -C debuginfo=0 -o /work/.ormas-cargo-driver /artifacts/cargo_driver.rs']
    if profile_id == 'linux-go-test-v1':
        return ['/bin/sh', '-c', 'rm -rf /work/.ormas-goproxy /work/.ormas-go-driver && mkdir -p /work/.ormas-goproxy /tmp/go-build /tmp/go && cp -R /artifacts/goproxy/. /work/.ormas-goproxy/ && GO111MODULE=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE=/tmp/go-build GOPATH=/tmp/go go build -trimpath -o /work/.ormas-go-driver /artifacts/go_driver.go']
    if profile_id == 'linux-node-pnpm-test-v1':
        return ['/bin/sh', '-c', 'mkdir -p /work/.ormas-install /work/.ormas-store /work/.ormas-pnpm && cp /artifacts/package.json /artifacts/pnpm-lock.yaml /work/.ormas-install/ && cp -R /artifacts/pnpm-store/. /work/.ormas-store/ && tar -xzf /artifacts/pnpm.tgz -C /work/.ormas-pnpm && cd /work/.ormas-install && NPM_CONFIG_USERCONFIG=/artifacts/npmrc-user NPM_CONFIG_GLOBALCONFIG=/artifacts/npmrc-global NPM_CONFIG_REGISTRY=https://registry.npmjs.org COREPACK_ENABLE_NETWORK=0 node /work/.ormas-pnpm/package/bin/pnpm.cjs install --offline --frozen-lockfile --ignore-scripts --ignore-workspace --store-dir /work/.ormas-store --registry=https://registry.npmjs.org && if [ -d node_modules ]; then mv node_modules /work/node_modules; fi']
    # --- graded plain-command mode: begin pytest-installer ---
    # served: if profile_id in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'}:
    if profile_id in _PYTEST_PROFILE_IDS:
    # --- graded plain-command mode: end pytest-installer ---
        return ['/bin/sh', '-c', 'python3 -m venv /work/.venv && /work/.venv/bin/python -m pip --isolated install --disable-pip-version-check --no-index --no-deps --find-links=/artifacts --require-hashes --only-binary=:all: -r requirements.lock']
    if profile_id in {'linux-node-test-v1', 'linux-node-browser-v1', 'linux-node-browser-http-v1'}:
        return ['/bin/sh', '-c', 'mkdir /work/.ormas-install && cp /artifacts/package*.json /work/.ormas-install/ && cd /work/.ormas-install && for artifact in /artifacts/*.tgz; do [ ! -f "$artifact" ] || npm cache add "$artifact" --cache /work/.ormas-cache --offline --ignore-scripts --userconfig=/artifacts/npmrc-user --globalconfig=/artifacts/npmrc-global; done && npm ci --offline --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org --cache=/work/.ormas-cache --userconfig=/artifacts/npmrc-user --globalconfig=/artifacts/npmrc-global && if [ -d node_modules ]; then mv node_modules /work/node_modules; fi']
    raise RuntimeRefusal('unsupported_runtime_profile')


def _bounded(argv, *, cwd, deadline, cap, env=None):
    """Drain combined output without allowing a pipe or memory deadlock."""
    if time.monotonic() >= deadline:
        raise RuntimeRefusal("verification_timeout")
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True)
    output = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeRefusal("verification_timeout")
                for key, _ in selector.select(min(remaining, 0.1)):
                    block = os.read(key.fileobj.fileno(), 65536)
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    if len(output) + len(block) > cap:
                        raise RuntimeRefusal("verification_output_limit")
                    output.extend(block)
        return proc.wait(timeout=max(0.01, deadline - time.monotonic())), bytes(output)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        proc.stdout.close()


def _source_file(root_fd, name, directory_modes):
    parts = name.split("/")
    if not name or any(p in ("", ".", "..", ".git") for p in parts) or "\\" in name:
        raise RuntimeRefusal("unsupported_source_path")
    fd = os.dup(root_fd)
    try:
        for index, part in enumerate(parts[:-1]):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            directory_modes["/".join(parts[:index + 1])] = stat.S_IMODE(os.fstat(child).st_mode) & 0o777
            os.close(fd)
            fd = child
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)


def safe_git_argv(*args):
    # Command-line settings override repository config, including includes. Git's
    # fsmonitor is executable code even for an otherwise read-only ls-files/status.
    return ['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
            '-c', 'core.excludesFile=/dev/null', *args]


def validate_repository_gitlinks(value):
    if not isinstance(value, dict) or len(value) > 1000 or any(
            not isinstance(path, str) or not path or path.startswith(('/', '~'))
            or '\\' in path or any(part in ('', '.', '..', '.git') for part in path.split('/'))
            or not isinstance(oid, str) or not re.fullmatch('[0-9a-f]{40}', oid)
            for path, oid in value.items()):
        raise RuntimeRefusal('invalid_repository_gitlinks')
    return dict(value)


def _indexed_gitlinks(source, deadline, env):
    code, raw = _bounded(safe_git_argv('ls-files', '--stage', '-z'),
                        cwd=source, deadline=deadline, cap=4 * 1024 * 1024, env=env)
    if code:
        raise RuntimeRefusal('source_inventory_unavailable')
    links = {}
    for entry in raw.split(b'\0'):
        if not entry:
            continue
        metadata, path = entry.split(b'\t', 1)
        mode, oid, stage = metadata.split()
        if mode == b'160000':
            if stage != b'0':
                raise RuntimeRefusal('repository_gitlink_changed')
            links[os.fsdecode(path)] = oid.decode('ascii')
    return validate_repository_gitlinks(links)


def _empty_gitlink(root_fd, name, directory_modes):
    try:
        fd = _source_file(root_fd, name, directory_modes)
    except FileNotFoundError:
        return
    except OSError:
        raise RuntimeRefusal('repository_gitlink_materialized') from None
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise RuntimeRefusal('repository_gitlink_materialized')
        with os.scandir(fd) as entries:
            if next(entries, None) is not None:
                raise RuntimeRefusal('repository_gitlink_materialized')
    finally:
        os.close(fd)


def _snapshot(source, target, cfg, deadline, env):
    # Unversioned exclusions are not transferable to a fresh validator clone.
    # Refuse them instead of silently hiding material or exposing ignored files.
    code, local_excludes = _bounded(safe_git_argv('config', '--local', '--includes', '--get', 'core.excludesFile'),
                                    cwd=source, deadline=deadline, cap=4096, env=env)
    if code == 0 and local_excludes.strip():
        raise RuntimeRefusal('repository_exclusion_override_unsupported')
    code, exclude_path = _bounded(safe_git_argv('rev-parse', '--git-path', 'info/exclude'),
                                  cwd=source, deadline=deadline, cap=4096, env=env)
    if code:
        raise RuntimeRefusal('source_inventory_unavailable')
    path = Path(os.fsdecode(exclude_path.strip()))
    if not path.is_absolute():
        path = source / path
    if path.exists():
        if path.is_symlink() or path.stat().st_size > 65536:
            raise RuntimeRefusal('repository_exclusion_override_unsupported')
        if any(line.strip() and not line.lstrip().startswith('#') for line in path.read_text().splitlines()):
            raise RuntimeRefusal('repository_exclusion_override_unsupported')
    code, raw = _bounded(safe_git_argv("ls-files", "-z", "--cached", "--others", "--exclude-standard"),
                         cwd=source, deadline=deadline, cap=4 * 1024 * 1024, env=env)
    if code:
        raise RuntimeRefusal("source_inventory_unavailable")
    names = sorted(set(os.fsdecode(n) for n in raw.split(b"\0") if n))
    gitlinks = validate_repository_gitlinks(cfg.get('repository_gitlinks', {}))
    if _indexed_gitlinks(source, deadline, env) != gitlinks:
        raise RuntimeRefusal('repository_gitlink_changed')
    if len(names) > cfg["limits"]["max_files"]:
        raise RuntimeRefusal("source_file_limit")
    fingerprints = {}
    directory_modes = {}
    total = 0
    root_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in names:
            if name.split('/')[0] in {'.venv', 'venv', 'node_modules', '.ormas-install', '.ormas-cache'}:
                raise RuntimeRefusal('source_installed_artifacts_refused')
            if time.monotonic() >= deadline:
                raise RuntimeRefusal("verification_timeout")
            if name in gitlinks:
                _empty_gitlink(root_fd, name, directory_modes)
                (target / name).mkdir(parents=True, exist_ok=False)
                fingerprints[name] = 'gitlink:' + gitlinks[name]
                continue
            try:
                fd = _source_file(root_fd, name, directory_modes)
            except FileNotFoundError:
                continue  # A deleted candidate file is absent in the copy too.
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise RuntimeRefusal("unsupported_source_file")
                total += before.st_size
                if total > cfg["limits"].get("source_max_bytes", cfg["limits"]["max_bytes"]):
                    raise RuntimeRefusal("source_byte_limit")
                dest = target / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                count = 0
                with dest.open("xb") as output:
                    while True:
                        block = stream.read(min(65536, before.st_size - count + 1))
                        if not block:
                            break
                        count += len(block)
                        if count > before.st_size:
                            raise RuntimeRefusal("source_changed_during_copy")
                        output.write(block)
                        digest.update(block)
                after = os.fstat(stream.fileno())
                if (count != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                        or before.st_ctime_ns != after.st_ctime_ns):
                    raise RuntimeRefusal("source_changed_during_copy")
                dest.chmod(stat.S_IMODE(before.st_mode) & 0o777)
                fingerprints[name] = digest.hexdigest()
        # Recheck opaque boundaries after the copy; never recurse into a submodule.
        for name in gitlinks:
            _empty_gitlink(root_fd, name, directory_modes)
        if _indexed_gitlinks(source, deadline, env) != gitlinks:
            raise RuntimeRefusal('repository_gitlink_changed')
    finally:
        os.close(root_fd)
    for name, expected in cfg["lock_files"].items():
        if fingerprints.get(name) != expected:
            raise RuntimeRefusal("dependency_lock_changed")
    for name, mode in sorted(directory_modes.items(), key=lambda item: item[0].count("/"), reverse=True):
        (target / name).chmod(mode)
    target.chmod(stat.S_IMODE(source.stat().st_mode) & 0o777)
    return fingerprints


def validate_service(value):
    if not isinstance(value, dict) or set(value) != {'argv', 'port'}:
        raise RuntimeRefusal('invalid_candidate_service')
    argv, port = value['argv'], value['port']
    if (not isinstance(argv, list) or not 2 <= len(argv) <= 32 or argv[0] != 'node'
            or any(not isinstance(a, str) or not a or len(a) > 1024 or '\0' in a for a in argv)
            or argv[1].startswith(('-', '/', '~')) or '\\' in argv[1]
            or any(p in ('', '.', '..', '.git', 'node_modules') for p in argv[1].split('/'))
            or not argv[1].endswith(('.js', '.cjs', '.mjs'))
            or type(port) is not int or not 1024 <= port <= 65535):
        raise RuntimeRefusal('invalid_candidate_service')
    return {'argv': list(argv), 'port': port}


class CandidateService:
    """One foreground service; bounded drained logs never enter the test report."""
    def __init__(self, argv, *, cwd, env, deadline, cap=65536):
        self.error = None
        self.proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        self.thread = threading.Thread(target=self._drain, args=(deadline, cap), daemon=True)
        self.thread.start()

    def _drain(self, deadline, cap):
        size = 0
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.proc.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    if time.monotonic() >= deadline:
                        raise RuntimeRefusal('candidate_service_timeout')
                    for key, _ in selector.select(.1):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                        size += len(chunk)
                        if size > cap:
                            raise RuntimeRefusal('candidate_service_output_limit')
        except Exception as exc:
            self.error = str(exc) if isinstance(exc, RuntimeRefusal) else 'candidate_service_failed'

    def check(self):
        if self.error or self.proc.poll() is not None:
            raise RuntimeRefusal(self.error or 'candidate_service_exited')

    def close(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.proc.wait(timeout=5)
        self.thread.join(timeout=5)
        self.proc.stdout.close()
        if self.thread.is_alive():
            raise RuntimeRefusal('candidate_service_cleanup_failed')


def _validate_config(cfg):
    keys = {"schema_version", "image", "platform", "profile_id", "argv", "env",
            "lock_files", "limits", "install_argv", "acceptance_files"}
    # --- graded plain-command mode: begin config-key ---
    if isinstance(cfg, dict) and 'candidate_argv' in cfg:
        keys.add('candidate_argv')
    # --- graded plain-command mode: end config-key ---
    if isinstance(cfg, dict) and cfg.get('profile_id') == 'linux-node-browser-http-v1':
        keys.add('service')
    if isinstance(cfg, dict) and 'repository_gitlinks' in cfg:
        # --- graded plain-command mode: begin pytest-gitlinks ---
        # served: if (cfg.get('profile_id') not in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'}
        # served:         or not isinstance(cfg.get('limits'), dict)
        # served:         or 'source_max_bytes' not in cfg['limits']):
        if (cfg.get('profile_id') not in _PYTEST_PROFILE_IDS
                or not isinstance(cfg.get('limits'), dict)
                or 'source_max_bytes' not in cfg['limits']):
        # --- graded plain-command mode: end pytest-gitlinks ---
            raise RuntimeRefusal('repository_gitlinks_unsupported')
        keys.add('repository_gitlinks')
        validate_repository_gitlinks(cfg['repository_gitlinks'])
    if not isinstance(cfg, dict) or set(cfg) != keys or cfg["schema_version"] != "ormas.oci-verifier.v2":
        raise RuntimeRefusal("invalid_runtime_config")
    if 'service' in cfg:
        validate_service(cfg['service'])
    if not isinstance(cfg["image"], str) or not re.fullmatch(
            r"(?:python|node|golang|rust|mcr\.microsoft\.com/playwright)@sha256:[0-9a-f]{64}", cfg["image"]):
        raise RuntimeRefusal("invalid_runtime_image")
    if cfg["platform"] != "linux/amd64":
        raise RuntimeRefusal("unsupported_runtime_platform")
    limits = cfg["limits"]
    bounds = {"timeout_s": 600, "cpus": 2, "memory_mib": 4096, "disk_mib": 4096,
              "output_bytes": 1048576, "max_files": 10000, "max_bytes": 67108864}
    if isinstance(limits, dict) and 'source_max_bytes' in limits:
        # --- graded plain-command mode: begin pytest-source-limit ---
        # served: if cfg.get('profile_id') not in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1',
# served:                                        'linux-node-test-v1', 'linux-node-pnpm-test-v1',
# served:                                        'linux-go-test-v1', 'linux-cargo-test-v1'}:
        if cfg.get('profile_id') not in _PYTEST_PROFILE_IDS | {
                'linux-node-test-v1', 'linux-node-pnpm-test-v1', 'linux-go-test-v1', 'linux-cargo-test-v1'}:
        # --- graded plain-command mode: end pytest-source-limit ---
            raise RuntimeRefusal('invalid_runtime_limits')
        bounds['source_max_bytes'] = 536870912
    if not isinstance(limits, dict) or set(limits) != set(bounds):
        raise RuntimeRefusal("invalid_runtime_limits")
    if any(type(limits[k]) is not int or not 1 <= limits[k] <= maximum for k, maximum in bounds.items()):
        raise RuntimeRefusal("invalid_runtime_limits")
    for key in ("argv", "install_argv"):
        if not isinstance(cfg[key], list) or not all(isinstance(x, str) and x and "\0" not in x for x in cfg[key]):
            raise RuntimeRefusal("invalid_runtime_argv")
    if not isinstance(cfg['profile_id'], str):
        raise RuntimeRefusal('unsupported_runtime_profile')
    if cfg['install_argv'] != installer_argv(cfg['profile_id']):
        raise RuntimeRefusal('unapproved_installer_command')
    # --- graded plain-command mode: begin candidate-validation ---
    if 'candidate_argv' in cfg:
        argv = cfg['candidate_argv']
        if (cfg['profile_id'] not in {'linux-node-test-v1', 'linux-node-pnpm-test-v1',
                                      'linux-go-test-v1', 'linux-cargo-test-v1'}
                and (cfg['profile_id'] not in _PYTEST_PROFILE_IDS or argv != cfg['argv']
                or argv[:3] != ['/work/.venv/bin/python', '-m', 'pytest']
                or len(argv) > 128
                or any(len(a) > 16384 or a.startswith(('/', '~')) or '..' in a.split('/')
                       for a in argv[3:]))):
            raise RuntimeRefusal('invalid_candidate_argv')
    # --- graded plain-command mode: end candidate-validation ---
    # --- graded plain-command mode: begin node-candidate-validation ---
    if 'candidate_argv' in cfg and cfg['profile_id'] in {
            'linux-node-test-v1', 'linux-node-pnpm-test-v1'}:
        argv = cfg['candidate_argv']
        if (not argv or argv != cfg['argv'] or len(argv) > 128
                or any(len(a) > 16384 or a.startswith(('/', '~')) or '..' in a.split('/')
                       for a in argv[1:])):
            raise RuntimeRefusal('invalid_candidate_argv')
        if argv[0] == 'npm' or (cfg['profile_id'] == 'linux-node-pnpm-test-v1'
                                and argv[:2] in (['pnpm', 'test'], ['pnpm', 'run'])):
            if argv[0] == 'npm':
                valid = (argv[:2] in (['npm', 'test'], ['npm', 'run'])
                         and (argv[:2] != ['npm', 'run'] or argv[2:3] == ['test']))
            else:
                valid = (argv[:2] in (['pnpm', 'test'], ['pnpm', 'run'])
                         and (argv[:2] != ['pnpm', 'run'] or argv[2:3] == ['test']))
            if not valid:
                raise RuntimeRefusal('invalid_candidate_argv')
            # The frozen package script is expanded by structured_test_argv after projection.
        else:
            try:
                structured_test_argv(cfg, None, '/tmp/ormas-node-candidate.xml')
            except RuntimeRefusal:
                raise RuntimeRefusal('invalid_candidate_argv') from None
    if 'candidate_argv' in cfg and cfg['profile_id'] == 'linux-go-test-v1':
        argv = cfg['candidate_argv']
        if (not argv or argv != cfg['argv'] or len(argv) > 128
                or any(len(a) > 16384 or a.startswith(('/', '~')) or '..' in a.split('/')
                       for a in argv[1:])):
            raise RuntimeRefusal('invalid_candidate_argv')
        try:
            structured_test_argv(cfg, None, '/tmp/ormas-go-candidate.json')
        except RuntimeRefusal:
            raise RuntimeRefusal('invalid_candidate_argv') from None
    if 'candidate_argv' in cfg and cfg['profile_id'] == 'linux-cargo-test-v1':
        argv = cfg['candidate_argv']
        if (not argv or argv != cfg['argv'] or len(argv) > 128
                or any(len(a) > 16384 or a.startswith(('/', '~')) or '..' in a.split('/')
                       for a in argv[1:])):
            raise RuntimeRefusal('invalid_candidate_argv')
        try:
            structured_test_argv(cfg, None, '/tmp/ormas-cargo-candidate.json')
        except RuntimeRefusal:
            raise RuntimeRefusal('invalid_candidate_argv') from None
    # --- graded plain-command mode: end node-candidate-validation ---
    files = cfg['acceptance_files']
    if not isinstance(files, dict) or not files or len(files) > 1000 or any(
            not isinstance(name, str) or name.startswith(('/', '~')) or '\\' in name
            or any(p in ('', '.', '..', '.git', '.venv', 'node_modules') for p in name.split('/'))
            or not isinstance(sha, str) or not re.fullmatch('[0-9a-f]{64}', sha) for name, sha in files.items()):
        raise RuntimeRefusal('invalid_acceptance_files')
    if not cfg["argv"]:
        raise RuntimeRefusal("invalid_runtime_argv")
    if not isinstance(cfg["env"], dict) or set(cfg["env"]) - {"LANG", "LC_ALL", "TZ", "PYTHONDONTWRITEBYTECODE"}:
        raise RuntimeRefusal("unsupported_runtime_environment")
    if any(not isinstance(v, str) or "\0" in v for v in cfg["env"].values()):
        raise RuntimeRefusal("unsupported_runtime_environment")
    if not isinstance(cfg["lock_files"], dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
            for k, v in cfg["lock_files"].items()):
        raise RuntimeRefusal("invalid_dependency_locks")


def _share_rootless_projection(root):
    """Expose scratch owner read/execute to its mapped group, never to others.

    The containing scratch directory remains 0700. Only explicit readonly bind
    mounts enter containers; the original checkout and credentials are untouched.
    """
    uid, gid = os.getuid(), os.getgid()
    for path in [root, *root.rglob('*')]:
        item = path.lstat()
        if (item.st_uid != uid
                or not (stat.S_ISREG(item.st_mode) or stat.S_ISDIR(item.st_mode))):
            raise RuntimeRefusal('rootless_projection_owner_mismatch')
        mode = stat.S_IMODE(item.st_mode) & 0o700
        if item.st_gid != gid:
            os.chown(path, -1, gid, follow_symlinks=False)
        path.chmod(mode | ((mode >> 3) & 0o050))


def _check_rootless_map(raw, host_id):
    try:
        rows = [tuple(map(int, line.split())) for line in raw.decode('ascii').splitlines()]
    except (ValueError, UnicodeError):
        raise RuntimeRefusal('rootless_identity_map_mismatch') from None
    if (not rows or any(len(row) != 3 for row in rows)
            or rows[0] != (0, host_id, 1)):
        raise RuntimeRefusal('rootless_identity_map_mismatch')


def run_verifier(cfg, *, cwd=None):
    _validate_config(cfg)
    source = Path(cwd or os.getcwd()).resolve()
    deadline = time.monotonic() + cfg["limits"]["timeout_s"]
    cap = cfg["limits"]["output_bytes"]
    host_env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(Path.home()),
                "LANG": "C.UTF-8", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for exe in ("docker", "git"):
        path = shutil.which(exe, path=host_env["PATH"])
        if path is None or Path(path).resolve().is_relative_to(source):
            raise RuntimeRefusal("runtime_executable_unavailable")
    uid, gid = os.getuid(), os.getgid()
    if uid == 0:
        raise RuntimeRefusal("runtime_nonroot_required")
    token = "ormas-verify-" + uuid.uuid4().hex
    verifier, installer, volume = token + "-check", token + "-install", token + "-data"
    candidate_container, driver_volume = token + '-candidate', token + '-driver'
    temporary_root = Path(tempfile.gettempdir()).resolve()
    if temporary_root == source or source in temporary_root.parents:
        raise RuntimeRefusal("scratch_root_inside_candidate")
    scratch = Path(tempfile.mkdtemp(prefix="ormas-oci-", dir=temporary_root))
    candidate = scratch / "candidate"
    candidate.mkdir()
    old_handlers = {}
    # --- graded plain-command mode: begin short-socket-root ---
    bridge = None
    bridge_socket_root = None
    bridge_path = scratch / 'bridge' / 'socket'
    if len(os.fsencode(bridge_path)) >= 108:
        # A sibling stays in the scratch mount visible to the Docker daemon.
        bridge_socket_root = Path(tempfile.mkdtemp(prefix='b-', dir=temporary_root))
        bridge_path = bridge_socket_root / 'socket'
        if len(os.fsencode(bridge_path)) >= 108:
            shutil.rmtree(bridge_socket_root)
            bridge_socket_root = None
            shutil.rmtree(scratch)
            raise RuntimeRefusal('runtime_unavailable')
    # served: bridge = None
    # --- graded plain-command mode: end short-socket-root ---
    service = None
    # This small, credential-free cleanup process survives a SIGKILL of the
    # verifier. It has only this invocation's exact container/volume/temp names.
    guard = subprocess.Popen([sys.executable, '-I', '-S', '-c', _CLEANUP_GUARD,
                              # --- graded plain-command mode: begin cleanup-guard-launch ---
                              json.dumps([os.getpid(), cfg['limits']['timeout_s'] + 40, str(scratch),
                                          [installer, verifier, candidate_container], [volume, driver_volume],
                                          str(bridge_socket_root) if bridge_socket_root is not None else None])],
                              # served: json.dumps([os.getpid(), cfg['limits']['timeout_s'] + 40, str(scratch),
                              # served:             [installer, verifier, candidate_container], [volume, driver_volume]])],
                              # --- graded plain-command mode: end cleanup-guard-launch ---
                             cwd='/', env=host_env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)

    def cancel(signum, frame):
        raise RuntimeRefusal("verification_cancelled")

    def command(argv, *, required=True, limit=cap):
        code, output = _bounded(argv, cwd=scratch, deadline=deadline, cap=limit, env=host_env)
        if required and code:
            raise RuntimeRefusal("runtime_setup_failed")
        return code, output

    try:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            old_handlers[sig] = signal.signal(sig, cancel)
        _snapshot(source, candidate, cfg, deadline, host_env)
        driver = scratch / 'driver'
        driver.mkdir()
        acceptance_projection(candidate, driver, cfg)
        artifacts = scratch / 'artifacts'
        artifacts.mkdir()
        report_path = '/tmp/' + uuid.uuid4().hex + '.xml'
        test_argv, report_kind = structured_test_argv(cfg, driver, report_path)
        fetch_dependencies(cfg, candidate, artifacts, deadline, (source, scratch))
        code, info = command(["docker", "info", "--format", "{{json .}}"], required=False)
        try:
            runtime_info = json.loads(info)
        except (ValueError, UnicodeError):
            raise RuntimeRefusal("runtime_platform_unavailable") from None
        if (code or not isinstance(runtime_info, dict) or runtime_info.get('OSType') != 'linux'
                or runtime_info.get('Architecture') not in ('x86_64', 'amd64')):
            raise RuntimeRefusal("runtime_platform_unavailable")
        rootless = bool({'rootless', 'name=rootless'}.intersection(runtime_info.get('SecurityOptions') or []))
        # Guest group 0 maps to the checker's ordinary host group in rootless
        # Docker. Only projection readers need it. Candidate processes retain
        # their nonzero UID and original group, distinct from the keeper/probe.
        reader_gid = 0 if rootless else gid
        code, _ = command(["docker", "image", "inspect", cfg["image"]], required=False)
        if code:
            command(["docker", "pull", "--platform", cfg["platform"], cfg["image"]])
        # Reap only expired volumes from this primitive. Docker refuses a volume
        # still in use, so concurrent current executions cannot lose their data.
        _, old_volumes = command(["docker", "volume", "ls", "-q", "--filter", "label=ormas.verifier=v1"])
        for old_volume in old_volumes.decode().splitlines():
            code, metadata = command(["docker", "volume", "inspect", old_volume], required=False)
            # Another verifier can remove its finished volume after the list.
            # Reaping is opportunistic; never delete an uninspected volume.
            if code:
                continue
            expiry = json.loads(metadata)[0].get("Labels", {}).get("ormas.expires", "")
            if expiry.isdigit() and int(expiry) < int(time.time()):
                command(["docker", "volume", "rm", old_volume], required=False)
        for name in (volume, driver_volume):
            command(["docker", "volume", "create", "--driver", "local", "--label", "ormas.verifier=v1",
                     "--label", f"ormas.expires={int(time.time()) + cfg['limits']['timeout_s'] + 60}",
                     "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt",
                     f"o=size={max(1, min(cfg['limits']['disk_mib'] // 4, cfg['limits']['memory_mib'] // 4))}m,uid={uid},gid={gid},mode=0700", name])
        tmpfs_mib = 1024 if cfg['profile_id'] == 'linux-cargo-test-v1' else 256
        common = ["docker", "run", "--rm", "--pull", "never", "--platform", cfg["platform"],
                  "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                  "--tmpfs", f"/tmp:rw,exec,size={tmpfs_mib}m", "--memory", f"{max(1, cfg['limits']['memory_mib'] // 4)}m",
                  "--cpus", str(cfg["limits"]["cpus"] / 2), "--pids-limit", "128", "--shm-size", "128m",
                  "-w", "/work", "-e", "HOME=/tmp", "-e", "CI=1", "-e", "PYTHONDONTWRITEBYTECODE=1",
                  "-e", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1"]
        for key, value in sorted(cfg["env"].items()):
            common += ["-e", key + "=" + value]
        # --- graded plain-command mode: begin pytest-path ---
        # served: if cfg['profile_id'] in {'linux-python-pytest-v1', 'linux-python-pytest-git-v1'}:
        if cfg['profile_id'] in _PYTEST_PROFILE_IDS:
        # --- graded plain-command mode: end pytest-path ---
            common += ['-e', 'PATH=/work/.venv/bin:/usr/local/bin:/usr/bin:/bin']
        if cfg['profile_id'] == 'linux-go-test-v1':
            common += ['-e', 'PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin',
                      '-e', 'GOPATH=/tmp/go', '-e', 'GOMODCACHE=/tmp/go/pkg/mod',
                      '-e', 'GOCACHE=/tmp/go-build', '-e', 'GOSUMDB=off',
                      '-e', 'GOTOOLCHAIN=local', '-e', 'GO111MODULE=on', '-e', 'GOWORK=off',
                      '-e', 'GOPROXY=file:///work/.ormas-goproxy',
                      '-e', 'GOFLAGS=-mod=readonly']
        if cfg['profile_id'] == 'linux-cargo-test-v1':
            common += ['-e', 'PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin',
                      '-e', 'CARGO_HOME=/tmp/ormas-cargo-home',
                      '-e', 'CARGO_TARGET_DIR=/tmp/ormas-cargo-target',
                      '-e', 'CARGO_NET_OFFLINE=true', '-e', 'CARGO_BUILD_JOBS=2',
                      '-e', 'CARGO_TERM_COLOR=never', '-e', 'CARGO_INCREMENTAL=0',
                      '-e', 'RUST_BACKTRACE=0']
        bridge_root = scratch / 'bridge'
        bridge_root.mkdir(mode=0o700)
        helpers = scratch / 'helpers'
        helpers.mkdir()
        (helpers / 'ormas_acceptance.py').write_text(PYTHON_ACCEPTANCE_HELPER)
        (helpers / 'ormas_acceptance.js').write_text(NODE_HTTP_HELPER if 'service' in cfg else NODE_ACCEPTANCE_HELPER)
        def observe(argv, call_deadline, call_cap):
            # CLI options end at the fixed container id. Client argv never reaches
            # the host shell or controls Docker options/container selection.
            return _bounded(['docker', 'exec', '--user', f'{uid}:{gid}', candidate_container, *UMASK_ARGV,
                             '/usr/bin/timeout', '--signal=KILL', str(max(1, int(call_deadline - time.monotonic())))] + argv,
                            cwd=scratch, deadline=call_deadline, cap=call_cap, env=host_env)
        # --- graded plain-command mode: begin node-driver-selection ---
        if report_kind in _NODE_STRUCTURED_KINDS:
            (helpers / 'ormas_candidate.js').write_text(CANDIDATE_NODE_DRIVER)
            node_spec = json.dumps({'argv': test_argv, 'kind': report_kind, 'report_path': report_path})
            test_argv = ['node', '/ormas/helpers/ormas_candidate.js', node_spec,
                         str(cfg['limits']['timeout_s']), str(cap)]
            if 'candidate_argv' in cfg:
                node_helpers = scratch / 'node_helpers'
                node_helpers.mkdir()
                (node_helpers / 'ormas_candidate.js').write_text(CANDIDATE_NODE_DRIVER)
                node_helpers.chmod(0o755)
                (node_helpers / 'ormas_candidate.js').chmod(0o644)
                test_argv.append('--bridge')
        if report_kind in _GO_STRUCTURED_KINDS:
            go_spec = json.dumps({'argv': test_argv, 'kind': report_kind})
            test_argv = ['/work/.ormas-go-driver', go_spec,
                         str(cfg['limits']['timeout_s']), str(cap)]
            if 'candidate_argv' in cfg:
                test_argv.append('--bridge')
        if report_kind in _CARGO_STRUCTURED_KINDS:
            test_argv = ['/work/.ormas-cargo-driver', str(cfg['limits']['timeout_s']), str(cap),
                         *test_argv]
            if 'candidate_argv' in cfg:
                test_argv.append('--bridge')
        # --- graded plain-command mode: end node-driver-selection ---
        # --- graded plain-command mode: begin bridge-driver ---
        if bridge_socket_root is not None:
            bridge_root = bridge_socket_root
        bridge = CandidateBridge(bridge_path, observe, deadline=deadline, cap=cap)
        # served: bridge = CandidateBridge(bridge_root / 'socket', observe, deadline=deadline, cap=cap)
        bridge.max_timeout_s = cfg['limits']['timeout_s'] if 'candidate_argv' in cfg else 60
        (helpers / 'ormas_candidate.py').write_text(CANDIDATE_PYTEST_DRIVER)
        report_container = verifier
        if 'candidate_argv' in cfg:
            report_container = candidate_container
            if report_kind not in (_NODE_STRUCTURED_KINDS | _GO_STRUCTURED_KINDS
                                   | _CARGO_STRUCTURED_KINDS):
                test_argv = ['/work/.venv/bin/python', '-I', '-S', '/ormas/helpers/ormas_candidate.py',
                             json.dumps(test_argv), str(cfg['limits']['timeout_s']), str(cap)]
            # Keep pytest's own exit status from the trusted bridge; the driver
            # folds 2 (interrupted) and 5 (no tests collected) into one exit.
            bridge.candidate_returncode = None
            observe_candidate = bridge.execute

            def record_returncode(argv, call_deadline, call_cap):
                returncode, observed = observe_candidate(argv, call_deadline, call_cap)
                bridge.candidate_returncode = returncode
                return returncode, observed
            bridge.execute = record_returncode
        # --- graded plain-command mode: end bridge-driver ---
        bridge.start()
        for name, data_volume, projection in ((candidate_container, volume, candidate), (verifier, driver_volume, driver)):
            options = common + ['--mount', f'type=volume,source={data_volume},target=/work,volume-nocopy']
            driver_options = []
            if name == verifier:
                driver_options = ['--mount', f'type=bind,source={bridge_root},target=/ormas/bridge,readonly',
                                  '--mount', f'type=bind,source={helpers},target=/ormas/helpers,readonly',
                                  '-e', 'PYTHONPATH=/ormas/helpers', '-e', 'NODE_PATH=/ormas/helpers',
                                  '-e', 'PYTEST_DISABLE_PLUGIN_AUTOLOAD=1']
            # --- graded plain-command mode: begin node-candidate-helpers ---
            if name == candidate_container and 'candidate_argv' in cfg and report_kind in _NODE_STRUCTURED_KINDS:
                driver_options = ['--mount', f'type=bind,source={node_helpers},target=/ormas/helpers,readonly']
            # --- graded plain-command mode: end node-candidate-helpers ---
            # Keep each tmpfs mounted across install/test phases, with no network.
            command(options + driver_options + ['--name', name, '--network', 'none', '--detach',
                                                '--user', '0:0', '--entrypoint', '/bin/sleep',
                                                '--label', 'ormas.verifier=v2',
                                                '--label', f'ormas.parentpid={os.getpid()}',
                                                '--label', f'ormas.expires={int(time.time()) + cfg["limits"]["timeout_s"] + 10}',
                                                cfg['image'], str(cfg['limits']['timeout_s'] + 10)])
            if rootless and name == candidate_container:
                # Prove the selected daemon's actual namespace mapping before
                # granting group access or running anything from the checkout.
                for kind, host_id in (('uid', uid), ('gid', gid)):
                    _, mapping = command(['docker', 'exec', '--user', f'{uid}:{gid}', name,
                                          '/bin/cat', f'/proc/self/{kind}_map'], limit=4096)
                    _check_rootless_map(mapping, host_id)
                for projection_root in (candidate, driver, artifacts, helpers):
                    _share_rootless_projection(projection_root)
                os.chown(bridge_root, -1, gid)
                os.chown(bridge_root / 'socket', -1, gid)
                bridge_root.chmod(0o710)
                (bridge_root / 'socket').chmod(0o660)
            command(options + ['--name', installer, '--network', 'none', '--user', f'{uid}:{reader_gid}', '--mount',
                               f'type=bind,source={projection},target=/source,readonly', cfg['image'], *UMASK_ARGV,
                               'cp', '-a', '/source/.', '/work/'])
            if cfg['install_argv']:
                command(options + ['--name', installer, '--network', 'none', '--user', f'{uid}:{reader_gid}', '--mount',
                                   f'type=bind,source={artifacts},target=/artifacts,readonly', cfg['image'], *UMASK_ARGV,
                                   '/usr/bin/timeout', '--signal=KILL', str(max(1, int(deadline - time.monotonic())))]
                        + cfg['install_argv'])
        if 'service' in cfg:
            frozen = cfg['service']
            # Both containers remain network=none. Only this fixed, distinct-UID
            # core probe can observe the app's loopback, through a direct pipe.
            probe_uid = 65534 if uid != 65534 else 65533
            def http_observe(request, call_deadline, call_cap):
                service.check()
                spec = {**request, 'body': base64.b64encode(request['body']).decode(),
                        'port': frozen['port'], 'cap': call_cap,
                        'timeout_ms': max(1, int((call_deadline - time.monotonic()) * 1000) - 250)}
                argument = base64.b64encode(json.dumps(spec, separators=(',', ':')).encode()).decode()
                code, raw = _bounded(
                    ['docker', 'exec', '--user', f'{probe_uid}:{probe_uid}', '--workdir', '/',
                     '-e', 'NODE_OPTIONS=', '-e', 'NODE_PATH=', candidate_container, *UMASK_ARGV,
                     '/usr/bin/node', '-e', NODE_HTTP_PROBE, argument],
                    cwd=scratch, env=host_env, deadline=call_deadline,
                    cap=min(1500000, call_cap * 2 + 32768))
                if code:
                    raise RuntimeRefusal('candidate_http_probe_failed')
                try:
                    observed = json.loads(raw)
                    if isinstance(observed, dict) and isinstance(observed.get('error'), str):
                        raise RuntimeRefusal(observed['error'])
                    observed['body'] = base64.b64decode(observed['body'], validate=True)
                    _http_response(observed, call_cap)
                    return observed
                except (ValueError, TypeError, KeyError):
                    raise RuntimeRefusal('candidate_http_response_invalid') from None
            service = CandidateService(
                ['docker', 'exec', '--user', f'{uid}:{gid}', '--workdir', '/work',
                 '-e', 'PORT=' + str(frozen['port']), '-e', 'NODE_OPTIONS=', '-e', 'NODE_PATH=',
                 candidate_container, *UMASK_ARGV, '/usr/bin/node', *frozen['argv'][1:]],
                cwd=scratch, env=host_env, deadline=deadline)
            startup_deadline = min(deadline, time.monotonic() + 20)
            while True:
                service.check()
                try:
                    http_observe({'method': 'GET', 'path': '/', 'headers': {}, 'body': b''},
                                 min(startup_deadline, time.monotonic() + 2), cap)
                    break
                except RuntimeRefusal as exc:
                    if str(exc) != 'candidate_http_connection_refused' or time.monotonic() >= startup_deadline:
                        raise
                    time.sleep(.1)
            bridge.http_execute = http_observe
        code, output = command(["docker", "exec", '--user', f'{uid}:{reader_gid}', verifier, *UMASK_ARGV] + test_argv, required=False)
        # Drain any observation already accepted by the host before deciding.
        # A late transport/refusal result must not be hidden by a test report.
        bridge.close()
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        report = output
        # --- graded plain-command mode: begin node-result-parsing ---
        if report_kind in _CARGO_STRUCTURED_KINDS:
            if bridge.error:
                raise RuntimeRefusal(bridge.error)
            report, cargo_payload = _cargo_result_report(
                report_kind, report, allow_missing=True)
            cargo_returncode = cargo_payload['returncode']
            if cargo_returncode == 124:
                raise RuntimeRefusal('verification_timeout')
            if cargo_returncode == 125:
                raise RuntimeRefusal('verification_output_limit')
            if cargo_returncode not in {0, 1} or report is None:
                raise RuntimeRefusal('verifier_did_not_complete_assertions')
        if report_kind in _NODE_STRUCTURED_KINDS:
            if bridge.error:
                raise RuntimeRefusal(bridge.error)
            report, node_payload = _node_result_report(report_kind, report, allow_missing=True)
            node_returncode = node_payload['returncode']
            if node_returncode == 124:
                raise RuntimeRefusal('verification_timeout')
            if node_returncode == 125:
                raise RuntimeRefusal('verification_output_limit')
            valid_returncodes = {0, 1, 2} if report_kind == 'tsc-noemit' else {0, 1}
            if node_returncode not in valid_returncodes:
                raise RuntimeRefusal('verifier_did_not_complete_assertions')
            if report is None:
                raise RuntimeRefusal('structured_test_report_missing')
            expected_code = 0 if node_returncode == 0 else 1
            if code != expected_code:
                raise RuntimeRefusal('verifier_did_not_complete_assertions')
        if report_kind in _GO_STRUCTURED_KINDS:
            if bridge.error:
                raise RuntimeRefusal(bridge.error)
            report, go_payload = _go_result_report(report_kind, report, allow_missing=True)
            go_returncode = go_payload['returncode']
            if go_returncode == 124:
                raise RuntimeRefusal('verification_timeout')
            if go_returncode == 125:
                raise RuntimeRefusal('verification_output_limit')
            if go_returncode not in {0, 1}:
                raise RuntimeRefusal('verifier_did_not_complete_assertions')
            if report is None:
                raise RuntimeRefusal('structured_test_report_missing')
            expected_code = 0 if go_returncode == 0 else 1
            if code != expected_code:
                raise RuntimeRefusal('verifier_did_not_complete_assertions')
        # --- graded plain-command mode: end node-result-parsing ---
        if report_kind == 'junit-file':
            # --- graded plain-command mode: begin candidate-report ---
            # served: report_code, report = command(['docker', 'exec', verifier, *UMASK_ARGV, 'cat', report_path], required=False)
            if 'candidate_argv' in cfg and bridge.calls == 1 and bridge.error == 'verification_output_limit':
                # The one candidate pytest call exceeded the trusted cap; any report is unread.
                return candidate_error('verification_output_limit')
            report_gid = gid if 'candidate_argv' in cfg else reader_gid
            report_code, report = command(['docker', 'exec', '--user', f'{uid}:{report_gid}',
                                           report_container, *UMASK_ARGV, 'cat', report_path], required=False)
            if 'candidate_argv' in cfg:
                bridge.spawn_failure = False
                # Driver exits 0/1/2 only after relaying a bridge result; a refused
                # bridge call, missing or malformed report stays a refusal below.
                if (not bridge.error and bridge.calls == 1 and not report_code and code in (0, 1, 2)
                        and candidate_error_report(report, bridge.candidate_returncode)):
                    return candidate_error('verifier_did_not_complete_assertions')
            # --- graded plain-command mode: end candidate-report ---
            if report_code:
                raise RuntimeRefusal('structured_test_report_missing')
        outcome = structured_result(report_kind, report)
        if bridge.error or not bridge.calls:
            raise RuntimeRefusal(bridge.error or 'external_candidate_observation_required')
        if outcome == 'assertion' and bridge.spawn_failure:
            # The red came from a program the candidate could not start, not
            # from the behaviour under test; on the base this refuses before
            # any miner spend.
            raise RuntimeRefusal('candidate_subprocess_unavailable')
        if service is not None:
            service.check()
            if not bridge.http_observations:
                raise RuntimeRefusal('external_http_observation_required')
        if (code, outcome) not in {(0, 'pass'), (1, 'assertion')}:
            raise RuntimeRefusal('verifier_did_not_complete_assertions')
        return 86 if outcome == 'assertion' else 0
    finally:
        # Cleanup has its own small deadline even after the test exhausts its budget.
        for argv in (["docker", "rm", "-f", installer, verifier, candidate_container], ["docker", "volume", "rm", volume, driver_volume]):
            try:
                subprocess.run(argv, env=host_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                pass
        # --- graded plain-command mode: begin short-socket-cleanup ---
        try:
            if bridge is not None:
                bridge.close()
            if service is not None:
                service.close()
        finally:
            try:
                if bridge_socket_root is not None:
                    shutil.rmtree(bridge_socket_root)
            finally:
                for root, dirs, files in os.walk(scratch, topdown=True, followlinks=False):
                    os.chmod(root, 0o700)
                shutil.rmtree(scratch)
                for sig, handler in old_handlers.items():
                    signal.signal(sig, handler)
                guard.terminate()
                guard.wait(timeout=5)
        # served: if bridge is not None:
        # served:     bridge.close()
        # served: if service is not None:
        # served:     service.close()
        # served: for root, dirs, files in os.walk(scratch, topdown=True, followlinks=False):
        # served:     os.chmod(root, 0o700)
        # served: shutil.rmtree(scratch)
        # served: for sig, handler in old_handlers.items():
        # served:     signal.signal(sig, handler)
        # served: guard.terminate()
        # served: guard.wait(timeout=5)
        # --- graded plain-command mode: end short-socket-cleanup ---


import tarfile

_PNPM_PROFILE_ID = 'linux-node-pnpm-test-v1'
_PNPM_MANAGER_VERSION = '10.28.0'
_PNPM_TARBALL_URL = 'https://registry.npmjs.org/pnpm/-/pnpm-10.28.0.tgz'
_PNPM_TARBALL_SHA512 = '05df71d1421f21399e053fde567cea34d446fa02c76571441bfc1c7956e98e363088982d940465fd34480d4d90a0668bc12362f8aa88000a64e83d0b0e47be48'
_PNPM_STORE_VERSION = 'v10'
_PNPM_MAX_PACKAGES = 4096
_PNPM_MAX_UNPACK_BYTES = 1024 * 1024 * 1024
_PNPM_NAME_PATTERN = r'(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*'
_PNPM_VERSION_PATTERN = r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?'
_PNPM_PACKAGE_RE = re.compile(r'(' + _PNPM_NAME_PATTERN + r')@(' + _PNPM_VERSION_PATTERN + r')')
_PNPM_PEER_SUFFIX_RE = re.compile(r'(?:\([A-Za-z0-9@._+/\-]*\))+')


class _PnpmLockError(ValueError):
    pass


def _pnpm_lock_refusal():
    raise RuntimeRefusal('unsupported_pnpm_lock')


def _pnpm_yaml_single(text, pos):
    out = []
    index = pos + 1
    while index < len(text):
        char = text[index]
        if char == "'":
            if index + 1 < len(text) and text[index + 1] == "'":
                out.append("'")
                index += 2
                continue
            return ''.join(out), index + 1
        if ord(char) < 32 and char != '\t':
            raise _PnpmLockError()
        out.append(char)
        index += 1
    raise _PnpmLockError()


def _pnpm_yaml_double(text, pos):
    index = pos + 1
    while index < len(text):
        char = text[index]
        if char == '\\':
            index += 2
            continue
        if char == '"':
            token = text[pos:index + 1]
            try:
                value = json.loads(token)
            except (ValueError, TypeError):
                raise _PnpmLockError() from None
            if not isinstance(value, str):
                raise _PnpmLockError()
            return value, index + 1
        index += 1
    raise _PnpmLockError()


def _pnpm_yaml_flow(text):
    def skip(pos):
        while pos < len(text) and text[pos] == ' ':
            pos += 1
        return pos

    def value(pos, key_context=False):
        pos = skip(pos)
        if pos >= len(text):
            raise _PnpmLockError()
        char = text[pos]
        if char == '{':
            result = {}
            pos = skip(pos + 1)
            if pos < len(text) and text[pos] == '}':
                return result, pos + 1
            while True:
                key, pos = value(pos, True)
                if not isinstance(key, str) or not key:
                    raise _PnpmLockError()
                pos = skip(pos)
                if pos >= len(text) or text[pos] != ':':
                    raise _PnpmLockError()
                pos = skip(pos + 1)
                item, pos = value(pos)
                if key in result:
                    raise _PnpmLockError()
                result[key] = item
                pos = skip(pos)
                if pos < len(text) and text[pos] == ',':
                    pos = skip(pos + 1)
                    if pos < len(text) and text[pos] == '}':
                        return result, pos + 1
                    continue
                if pos < len(text) and text[pos] == '}':
                    return result, pos + 1
                raise _PnpmLockError()
        if char == '[':
            result = []
            pos = skip(pos + 1)
            if pos < len(text) and text[pos] == ']':
                return result, pos + 1
            while True:
                item, pos = value(pos)
                result.append(item)
                pos = skip(pos)
                if pos < len(text) and text[pos] == ',':
                    pos = skip(pos + 1)
                    if pos < len(text) and text[pos] == ']':
                        return result, pos + 1
                    continue
                if pos < len(text) and text[pos] == ']':
                    return result, pos + 1
                raise _PnpmLockError()
        if char == "'":
            return _pnpm_yaml_single(text, pos)
        if char == '"':
            return _pnpm_yaml_double(text, pos)
        if char in '&*!|>%@`{}[]':
            raise _PnpmLockError()
        start = pos
        while pos < len(text):
            current = text[pos]
            if current in ',{}[]':
                break
            if key_context and current == ':':
                break
            if current == '#' and (pos == 0 or text[pos - 1].isspace()):
                break
            if current == ':' and pos + 1 < len(text) and text[pos + 1] == ' ':
                raise _PnpmLockError()
            pos += 1
        token = text[start:pos].strip()
        if not token:
            raise _PnpmLockError()
        return token, pos

    parsed, end = value(0)
    if skip(end) != len(text):
        raise _PnpmLockError()
    return parsed


def _pnpm_yaml_key(raw):
    if not raw:
        raise _PnpmLockError()
    if raw[0] == "'":
        value, end = _pnpm_yaml_single(raw, 0)
    elif raw[0] == '"':
        value, end = _pnpm_yaml_double(raw, 0)
    else:
        if raw[0] in '!&*|>%@`{},[]' or raw.startswith(('- ', '? ', ': ')):
            raise _PnpmLockError()
        value, end = raw, len(raw)
    if end != len(raw) or not value or any(ord(char) < 32 for char in value):
        raise _PnpmLockError()
    return value


def _pnpm_yaml_mapping(content):
    single = double = False
    depth = 0
    index = 0
    while index < len(content):
        char = content[index]
        if single:
            if char == "'":
                if index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                single = False
        elif double:
            if char == '\\':
                index += 2
                continue
            if char == '"':
                double = False
        else:
            if char == "'":
                single = True
            elif char == '"':
                double = True
            elif char in '{[':
                depth += 1
            elif char in '}]':
                depth -= 1
                if depth < 0:
                    raise _PnpmLockError()
            elif char == ':' and depth == 0 and (
                    index + 1 == len(content) or content[index + 1] == ' '):
                return _pnpm_yaml_key(content[:index].strip()), content[index + 1:].strip()
        index += 1
    raise _PnpmLockError()


def _pnpm_yaml_value(text):
    if not text:
        raise _PnpmLockError()
    char = text[0]
    if char == "'":
        value, end = _pnpm_yaml_single(text, 0)
    elif char == '"':
        value, end = _pnpm_yaml_double(text, 0)
    elif char in '{[':
        return _pnpm_yaml_flow(text)
    else:
        if char in '&*!|>%@`' or text.startswith(('- ', '? ', ': ')):
            raise _PnpmLockError()
        if any(ord(item) < 32 for item in text):
            raise _PnpmLockError()
        return text
    if end != len(text):
        raise _PnpmLockError()
    return value


def _pnpm_yaml_block(rows, index, indent):
    if index >= len(rows) or rows[index][0] != indent:
        raise _PnpmLockError()
    list_mode = rows[index][1] == '-' or rows[index][1].startswith('- ')
    if list_mode:
        result = []
        while index < len(rows) and rows[index][0] == indent:
            content = rows[index][1]
            if not (content == '-' or content.startswith('- ')):
                break
            rest = content[1:].strip()
            index += 1
            if rest:
                result.append(_pnpm_yaml_value(rest))
                if index < len(rows) and rows[index][0] > indent:
                    raise _PnpmLockError()
            elif index < len(rows) and rows[index][0] > indent:
                if rows[index][0] != indent + 2:
                    raise _PnpmLockError()
                child, index = _pnpm_yaml_block(rows, index, indent + 2)
                result.append(child)
            else:
                result.append(None)
        return result, index
    result = {}
    while index < len(rows) and rows[index][0] == indent:
        content = rows[index][1]
        if content == '-' or content.startswith('- '):
            break
        key, rest = _pnpm_yaml_mapping(content)
        if key in result:
            raise _PnpmLockError()
        index += 1
        if rest:
            result[key] = _pnpm_yaml_value(rest)
            if index < len(rows) and rows[index][0] > indent:
                raise _PnpmLockError()
        elif index < len(rows) and rows[index][0] > indent:
            if rows[index][0] != indent + 2:
                raise _PnpmLockError()
            child, index = _pnpm_yaml_block(rows, index, indent + 2)
            result[key] = child
        else:
            result[key] = None
    return result, index


def _pnpm_yaml_load(raw):
    if not isinstance(raw, bytes):
        raise _PnpmLockError()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise _PnpmLockError() from None
    if text.startswith('\ufeff') or '\x00' in text:
        raise _PnpmLockError()
    rows = []
    for line in text.splitlines():
        if '\t' in line:
            raise _PnpmLockError()
        single = double = False
        cut = len(line)
        index = 0
        while index < len(line):
            char = line[index]
            if single:
                if char == "'":
                    if index + 1 < len(line) and line[index + 1] == "'":
                        index += 2
                        continue
                    single = False
            elif double:
                if char == '\\':
                    index += 2
                    continue
                if char == '"':
                    double = False
            else:
                if char == "'":
                    single = True
                elif char == '"':
                    double = True
                elif char == '#' and (index == 0 or line[index - 1].isspace()):
                    cut = index
                    break
            index += 1
        content = line[:cut].rstrip()
        if not content.strip():
            continue
        indent = len(content) - len(content.lstrip(' '))
        if indent % 2:
            raise _PnpmLockError()
        rows.append((indent, content.strip()))
    if not rows:
        raise _PnpmLockError()
    document, index = _pnpm_yaml_block(rows, 0, 0)
    if index != len(rows) or not isinstance(document, dict):
        raise _PnpmLockError()
    return document


def _pnpm_package_identity(key):
    if (not isinstance(key, str) or not key or key != key.strip()
            or '\\' in key or '://' in key):
        _pnpm_lock_refusal()
    match = _PNPM_PACKAGE_RE.fullmatch(key)
    if match is None:
        _pnpm_lock_refusal()
    name, version = match.groups()
    if '..' in name or name.startswith(('.', '_')):
        _pnpm_lock_refusal()
    return name, version


def _pnpm_tarball_url(name, version):
    if name.startswith('@'):
        scope, base = name.split('/', 1)
        return 'https://registry.npmjs.org/' + scope + '/' + base + '/-/' + base + '-' + version + '.tgz'
    return 'https://registry.npmjs.org/' + name + '/-/' + name + '-' + version + '.tgz'


def _pnpm_snapshot_identity(key, packages):
    if not isinstance(key, str) or not key or key != key.strip():
        _pnpm_lock_refusal()
    base = key
    if '(' in key:
        base, marker, _suffix = key.partition('(')
        suffix = key[len(base):]
        if not marker or _PNPM_PEER_SUFFIX_RE.fullmatch(suffix) is None or '..' in suffix:
            _pnpm_lock_refusal()
    if base not in packages:
        _pnpm_lock_refusal()
    return _pnpm_package_identity(base)


def _pnpm_dependency_spec(locks):
    if not isinstance(locks, dict) or set(locks) != {'pnpm-lock.yaml', 'package.json'}:
        _pnpm_lock_refusal()
    try:
        manifest = json.loads(locks['package.json'])
    except (ValueError, TypeError, UnicodeDecodeError):
        _pnpm_lock_refusal()
    if not isinstance(manifest, dict):
        _pnpm_lock_refusal()
    try:
        lock = _pnpm_yaml_load(locks['pnpm-lock.yaml'])
    except _PnpmLockError:
        raise RuntimeRefusal('unsupported_pnpm_lock') from None
    if lock.get('lockfileVersion') != '9.0':
        _pnpm_lock_refusal()
    importers = lock.get('importers')
    if not isinstance(importers, dict) or set(importers) != {'.'}:
        _pnpm_lock_refusal()
    importer = importers['.']
    if not isinstance(importer, dict):
        _pnpm_lock_refusal()
    clean_manifest = {key: manifest[key] for key in ('name', 'version', 'private') if key in manifest}
    for group in ('dependencies', 'devDependencies', 'optionalDependencies'):
        deps = manifest.get(group, {})
        if not isinstance(deps, dict) or any(
                not isinstance(version, str)
                or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None
                for version in deps.values()):
            raise RuntimeRefusal('node_direct_dependencies_must_be_pinned')
        locked = importer.get(group, {})
        if not isinstance(locked, dict) or set(locked) != set(deps):
            raise RuntimeRefusal('node_manifest_lock_mismatch')
        for name, version in deps.items():
            if _PNPM_NAME_PATTERN and re.fullmatch(_PNPM_NAME_PATTERN, name) is None:
                raise RuntimeRefusal('node_manifest_lock_mismatch')
            entry = locked[name]
            if not isinstance(entry, dict) or entry.get('specifier') != version:
                raise RuntimeRefusal('node_manifest_lock_mismatch')
            locked_version = entry.get('version')
            if not isinstance(locked_version, str):
                raise RuntimeRefusal('node_manifest_lock_mismatch')
            base_version = locked_version.split('(', 1)[0]
            if base_version != version:
                raise RuntimeRefusal('node_manifest_lock_mismatch')
        if deps:
            clean_manifest[group] = deps
    packages = lock.get('packages', {})
    if not isinstance(packages, dict) or len(packages) > _PNPM_MAX_PACKAGES:
        _pnpm_lock_refusal()
    artifacts = []
    for key in sorted(packages):
        name, version = _pnpm_package_identity(key)
        entry = packages[key]
        if not isinstance(entry, dict):
            _pnpm_lock_refusal()
        resolution = entry.get('resolution')
        if not isinstance(resolution, dict):
            _pnpm_lock_refusal()
        if any(field in resolution for field in ('repo', 'commit', 'type', 'directory')):
            _pnpm_lock_refusal()
        integrity = resolution.get('integrity')
        if (not isinstance(integrity, str)
                or re.fullmatch(r'sha(?:256|512)-[A-Za-z0-9+/]+={0,2}', integrity) is None):
            raise RuntimeRefusal('unsupported_node_registry_or_integrity')
        algorithm, encoded = integrity.split('-', 1)
        try:
            expected = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            raise RuntimeRefusal('invalid_dependency_integrity') from None
        if len(expected) != hashlib.new(algorithm).digest_size:
            raise RuntimeRefusal('invalid_dependency_integrity')
        url = _pnpm_tarball_url(name, version)
        if 'tarball' in resolution and resolution['tarball'] != url:
            raise RuntimeRefusal('unsupported_node_registry_or_integrity')
        artifacts.append({
            'url': url, 'algorithm': algorithm, 'digest': expected.hex(),
            'name': name, 'version': version,
        })
    snapshots = lock.get('snapshots', {})
    if not isinstance(snapshots, dict) or len(snapshots) > _PNPM_MAX_PACKAGES * 2:
        _pnpm_lock_refusal()
    for key, entry in snapshots.items():
        _pnpm_snapshot_identity(key, packages)
        if not isinstance(entry, dict):
            _pnpm_lock_refusal()
        for group in ('dependencies', 'optionalDependencies'):
            deps = entry.get(group, {})
            if not isinstance(deps, dict):
                _pnpm_lock_refusal()
            for name, version in deps.items():
                if re.fullmatch(_PNPM_NAME_PATTERN, name) is None or not isinstance(version, str):
                    _pnpm_lock_refusal()
                base_version = version.split('(', 1)[0]
                if re.fullmatch(_PNPM_VERSION_PATTERN, base_version) is None:
                    _pnpm_lock_refusal()
                if name + '@' + base_version not in packages:
                    _pnpm_lock_refusal()
    return artifacts, clean_manifest


_TAR_MAX_EXTENDED_HEADER_BYTES = 65536


def _make_bounded_tarinfo(budget):
    """Return a TarInfo subclass that bounds PAX/GNU metadata before reading it."""
    meta_headers = [0]

    class _BoundedTarInfo(tarfile.TarInfo):
        def _reserve_extended(self):
            if (type(self.size) is not int or self.size < 0
                    or self.size > _TAR_MAX_EXTENDED_HEADER_BYTES):
                raise RuntimeRefusal('extraction_budget_exceeded')
            meta_headers[0] += 1
            if meta_headers[0] > budget.member_cap:
                raise RuntimeRefusal('extraction_budget_exceeded')
            block_bytes = max(512, ((self.size + 511) // 512) * 512)
            budget.reserve(block_bytes, 0)

        def _proc_gnulong(self, tarfile_obj):
            self._reserve_extended()
            return super()._proc_gnulong(tarfile_obj)

        def _proc_pax(self, tarfile_obj):
            self._reserve_extended()
            return super()._proc_pax(tarfile_obj)

        def _proc_sparse(self, tarfile_obj):
            raise RuntimeRefusal('extraction_budget_exceeded')

        def _proc_gnusparse_00(self, next_member, raw_headers):
            raise RuntimeRefusal('extraction_budget_exceeded')

        def _proc_gnusparse_01(self, next_member, pax_headers):
            raise RuntimeRefusal('extraction_budget_exceeded')

        def _proc_gnusparse_10(self, next_member, pax_headers, tarfile_obj):
            raise RuntimeRefusal('extraction_budget_exceeded')

    return _BoundedTarInfo


def _iter_tar_stream(archive, refusal):
    """Yield tar members sequentially without materializing getmembers()."""
    while True:
        try:
            member = archive.next()
        except (tarfile.TarError, EOFError, OSError):
            raise RuntimeRefusal(refusal) from None
        if member is None:
            return
        if member.issparse():
            raise RuntimeRefusal('extraction_budget_exceeded')
        yield member


def _pnpm_store_add(store, tarball, name, version, integrity_hex, algorithm='sha512', budget=None):
    budget = budget if budget is not None else _ExtractionBudget()
    if hashlib.new(algorithm, tarball).hexdigest() != integrity_hex:
        raise RuntimeRefusal('dependency_integrity_failed')
    files = {}
    total = 0
    try:
        archive = tarfile.open(
            fileobj=io.BytesIO(tarball), mode='r|gz',
            tarinfo=_make_bounded_tarinfo(budget))
    except (tarfile.TarError, OSError):
        raise RuntimeRefusal('dependency_integrity_failed') from None
    with archive:
        for member in _iter_tar_stream(archive, 'dependency_integrity_failed'):
            if member.isdir():
                budget.reserve(0, 1)
                continue
            if not member.isfile():
                raise RuntimeRefusal('dependency_integrity_failed')
            parts = member.name.split('/')
            if (len(parts) < 2 or parts[0] != 'package'
                    or any(part in ('', '.', '..') for part in parts)
                    or '\\' in member.name):
                raise RuntimeRefusal('dependency_integrity_failed')
            relative = '/'.join(parts[1:])
            if member.size < 0:
                raise RuntimeRefusal('dependency_integrity_failed')
            total += member.size
            if total > _PNPM_MAX_UNPACK_BYTES:
                raise RuntimeRefusal('dependency_integrity_failed')
            try:
                source = archive.extractfile(member)
            except (OSError, tarfile.TarError):
                raise RuntimeRefusal('dependency_integrity_failed') from None
            fd, temporary = _temporary_member(store / _PNPM_STORE_VERSION)
            try:
                with os.fdopen(fd, 'wb') as output:
                    digest = _stream_member(
                        source, output, size=member.size, budget=budget,
                        refusal='dependency_integrity_failed', algorithm='sha512')
                mode = member.mode & 0o777
                suffix = '-exec' if mode & 0o111 else ''
                target = store / _PNPM_STORE_VERSION / 'files' / digest[:2] / (digest[2:] + suffix)
                if target.exists():
                    temporary.unlink()
                else:
                    _commit_member(temporary, target, mode)
            except Exception:
                try:
                    temporary.unlink()
                except OSError:
                    pass
                raise
            files[relative] = {
                'checkedAt': 1,
                'integrity': 'sha512-' + base64.b64encode(bytes.fromhex(digest)).decode(),
                'mode': mode,
                'size': member.size,
            }
    index_hex = integrity_hex[:64]
    index_name = (index_hex[2:] + '-' + name.replace('/', '+') + '@' + version + '.json')
    index_path = store / _PNPM_STORE_VERSION / 'index' / index_hex[:2] / index_name
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps({
        'name': name, 'version': version, 'requiresBuild': False, 'files': files,
    }, separators=(',', ':')))


def _pnpm_fetch_dependencies(cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session, extraction=None):
    extraction = extraction if extraction is not None else _ExtractionBudget(cfg)
    used = 0
    for index, artifact in enumerate(spec):
        target = artifacts / (str(index) + '.tgz')
        used += _download(artifact['url'], target, hosts={'registry.npmjs.org'},
                          deadline=deadline, budget=budget - used, session=session)
        if hashlib.new(artifact['algorithm'], target.read_bytes()).hexdigest() != artifact['digest']:
            raise RuntimeRefusal('dependency_integrity_failed')
    pnpm_target = artifacts / 'pnpm.tgz'
    used += _download(_PNPM_TARBALL_URL, pnpm_target, hosts={'registry.npmjs.org'},
                      deadline=deadline, budget=budget - used, session=session)
    if hashlib.sha512(pnpm_target.read_bytes()).hexdigest() != _PNPM_TARBALL_SHA512:
        raise RuntimeRefusal('dependency_integrity_failed')
    (artifacts / 'npmrc-user').write_text('')
    (artifacts / 'npmrc-global').write_text('')
    (artifacts / 'package.json').write_text(json.dumps(clean_manifest))
    (artifacts / 'pnpm-lock.yaml').write_bytes(raw_locks['pnpm-lock.yaml'])
    store = artifacts / 'pnpm-store'
    for index, artifact in enumerate(spec):
        _pnpm_store_add(store, (artifacts / (str(index) + '.tgz')).read_bytes(),
                        artifact['name'], artifact['version'], artifact['digest'],
                        artifact['algorithm'], budget=extraction)
    return used


def _pnpm_safe_extra(extra):
    if extra[:1] == ['--']:
        extra = extra[1:]

    def safe_path(value):
        return (bool(value) and not value.startswith(('-', '/', '~'))
                and '..' not in value and '\\' not in value
                and re.search(r'&&|\|\||[;|&<>`\r\n]|\$\(|\$\{', value) is None)

    index = 0
    while index < len(extra):
        argument = extra[index]
        if argument in {'-p', '--project'}:
            if index + 1 >= len(extra) or not safe_path(extra[index + 1]):
                raise RuntimeRefusal('unsupported_profile_command')
            index += 2
            continue
        if argument not in {'--silent', '--bail', '--run'} and not safe_path(argument):
            raise RuntimeRefusal('unsupported_profile_command')
        index += 1
    return extra


def _pnpm_structured_test_argv(cfg, candidate, report_path, _depth=0):
    if _depth > 2:
        raise RuntimeRefusal('unsupported_profile_command')
    argv = list(cfg['argv'])
    if argv[:2] in (['pnpm', 'test'], ['pnpm', 'run']):
        if argv[:2] == ['pnpm', 'run'] and argv[2:3] != ['test']:
            raise RuntimeRefusal('unsupported_profile_command')
        extra = _pnpm_safe_extra(argv[2:] if argv[:2] == ['pnpm', 'test'] else argv[3:])
        if candidate is None:
            raise RuntimeRefusal('unsupported_profile_command')
        try:
            manifest = json.loads((candidate / 'package.json').read_bytes())
            script = manifest.get('scripts', {}).get('test')
        except (OSError, ValueError, TypeError, AttributeError):
            raise RuntimeRefusal('test_script_required') from None
        if not isinstance(script, str):
            raise RuntimeRefusal('test_script_required')
        if re.search(r'&&|\|\||[;|&<>`\r\n]|\$\(|\$\{', script):
            raise RuntimeRefusal('unsupported_profile_command')
        try:
            script_argv = shlex.split(script)
        except ValueError:
            raise RuntimeRefusal('unsupported_profile_command') from None
        script_argv += extra
        if script_argv[:1] == ['pnpm']:
            return _pnpm_structured_test_argv(
                {'profile_id': _PNPM_PROFILE_ID, 'argv': script_argv},
                candidate, report_path, _depth + 1)
        return structured_test_argv(
            {'profile_id': _PNPM_PROFILE_ID, 'argv': script_argv}, candidate, report_path,
            _pnpm=False)
    if argv[:2] == ['pnpm', 'exec']:
        if len(argv) < 3:
            raise RuntimeRefusal('unsupported_profile_command')
        return _pnpm_structured_test_argv(
            {'profile_id': _PNPM_PROFILE_ID, 'argv': argv[2:]}, candidate, report_path, _depth + 1)
    if argv[:1] == ['pnpm']:
        raise RuntimeRefusal('unsupported_profile_command')
    return structured_test_argv(
        {'profile_id': _PNPM_PROFILE_ID, 'argv': argv}, candidate, report_path,
        _pnpm=False)


# --- linux-go-test-v1: closed go.mod/go.sum parsing, verified module prefetch ---
_GO_PROFILE_ID = 'linux-go-test-v1'
_GO_LOCAL_VERSION = (1, 26, 12)
_GO_VERSION_RE = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?')
_GO_MODULE_PATH_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._~-]*(?:/[A-Za-z0-9._~-]+)*')
_GO_TOOLCHAIN_RE = re.compile(r'go([0-9]+\.[0-9]+(?:\.[0-9]+)?)')
_GO_MAX_ZIP_BYTES = 1024 * 1024 * 1024


def _go_escape(value):
    """Go module.EscapePath/EscapeVersion: uppercase is !lower, bang is !!."""
    escaped = []
    for char in value:
        if 'A' <= char <= 'Z':
            escaped.append('!' + char.lower())
        elif char == '!':
            escaped.append('!!')
        else:
            escaped.append(char)
    return ''.join(escaped)


def _go_valid_module_path(value):
    if not isinstance(value, str) or not value or len(value) > 512:
        return False
    if value.startswith('/') or value.endswith('/') or '\\' in value or '..' in value:
        return False
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        return False
    if _GO_MODULE_PATH_RE.fullmatch(value) is None:
        return False
    return all(part not in ('', '.', '..') for part in value.split('/'))


def _go_valid_version(value):
    return (isinstance(value, str) and len(value) <= 256
            and _GO_VERSION_RE.fullmatch(value) is not None)


def _go_version_tuple(value):
    try:
        return tuple(int(part) for part in value.split('.'))
    except (ValueError, AttributeError):
        return None


def _go_version_at_most_local(value):
    parsed = _go_version_tuple(value)
    if parsed is None or len(parsed) > 3:
        return False
    padded = parsed + (0,) * (3 - len(parsed))
    return padded <= _GO_LOCAL_VERSION


def _go_parse_mod(raw):
    """Closed go.mod subset: module, go, toolchain, require; no replace/exclude."""
    if not isinstance(raw, bytes):
        raise RuntimeRefusal('unsupported_go_mod')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise RuntimeRefusal('unsupported_go_mod') from None
    if text.startswith('\ufeff') or '\x00' in text:
        raise RuntimeRefusal('unsupported_go_mod')
    module = None
    go_version = None
    toolchain = None
    requires = []
    in_require = False
    for line in text.splitlines():
        if any(ord(char) < 32 and char != '\t' for char in line):
            raise RuntimeRefusal('unsupported_go_mod')
        stripped = line.strip()
        if not stripped or stripped.startswith('//'):
            continue
        if '//' in stripped:
            stripped = stripped.split('//', 1)[0].rstrip()
            if not stripped:
                continue
        if in_require:
            if stripped == ')':
                in_require = False
                continue
            parts = stripped.split()
            if len(parts) != 2:
                raise RuntimeRefusal('unsupported_go_mod')
            path, version = parts
            if not _go_valid_module_path(path):
                raise RuntimeRefusal('invalid_go_module_path')
            if not _go_valid_version(version):
                raise RuntimeRefusal('unsupported_go_mod')
            requires.append((path, version))
            continue
        if stripped == 'require (':
            in_require = True
            continue
        if stripped == ')':
            raise RuntimeRefusal('unsupported_go_mod')
        parts = stripped.split()
        directive = parts[0]
        if directive == 'module':
            if len(parts) != 2 or module is not None:
                raise RuntimeRefusal('unsupported_go_mod')
            module = parts[1]
            if not _go_valid_module_path(module):
                raise RuntimeRefusal('invalid_go_module_path')
        elif directive == 'go':
            if len(parts) != 2 or go_version is not None:
                raise RuntimeRefusal('unsupported_go_mod')
            go_version = parts[1]
            if (re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', go_version) is None
                    or not _go_version_at_most_local(go_version)):
                raise RuntimeRefusal('unsupported_go_mod')
        elif directive == 'toolchain':
            if len(parts) != 2 or toolchain is not None:
                raise RuntimeRefusal('unsupported_go_mod')
            toolchain = parts[1]
            match = _GO_TOOLCHAIN_RE.fullmatch(toolchain)
            if match is None or not _go_version_at_most_local(match.group(1)):
                raise RuntimeRefusal('unsupported_go_mod')
        elif directive == 'require':
            if len(parts) != 3:
                raise RuntimeRefusal('unsupported_go_mod')
            path, version = parts[1], parts[2]
            if not _go_valid_module_path(path):
                raise RuntimeRefusal('invalid_go_module_path')
            if not _go_valid_version(version):
                raise RuntimeRefusal('unsupported_go_mod')
            requires.append((path, version))
        elif directive == 'replace':
            raise RuntimeRefusal('unsupported_go_mod')
        else:
            raise RuntimeRefusal('unsupported_go_mod')
    if in_require or module is None:
        raise RuntimeRefusal('unsupported_go_mod')
    seen = set()
    for path, _version in requires:
        if path in seen:
            raise RuntimeRefusal('unsupported_go_mod')
        seen.add(path)
    return {'module': module, 'go': go_version, 'toolchain': toolchain, 'requires': requires}


def _go_parse_sum(raw):
    """Parse `<module> <version>[/go.mod] h1:<base64-sha256>` checksum rows."""
    entries = {}
    if raw is None:
        return entries
    if not isinstance(raw, bytes):
        raise RuntimeRefusal('unsupported_go_sum')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise RuntimeRefusal('unsupported_go_sum') from None
    if '\x00' in text:
        raise RuntimeRefusal('unsupported_go_sum')
    for line in text.splitlines():
        if not line.strip():
            continue
        if any(ord(char) < 32 or ord(char) == 127 for char in line):
            raise RuntimeRefusal('unsupported_go_sum')
        parts = line.split()
        if len(parts) != 3:
            raise RuntimeRefusal('unsupported_go_sum')
        module, version, checksum = parts
        if not _go_valid_module_path(module):
            raise RuntimeRefusal('invalid_go_module_path')
        kind = 'zip'
        if version.endswith('/go.mod'):
            version = version[:-len('/go.mod')]
            kind = 'mod'
        if not _go_valid_version(version):
            raise RuntimeRefusal('unsupported_go_sum')
        if not checksum.startswith('h1:'):
            raise RuntimeRefusal('missing_go_checksum')
        encoded = checksum[3:]
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            raise RuntimeRefusal('invalid_go_checksum') from None
        if len(decoded) != 32 or base64.b64encode(decoded).decode() != encoded:
            raise RuntimeRefusal('invalid_go_checksum')
        entry = entries.setdefault((module, version), {})
        if kind in entry:
            raise RuntimeRefusal('unsupported_go_sum')
        entry[kind] = checksum
    return entries


_GO_PROXY_REDIRECT_PREFIXES = (('storage.googleapis.com', '/proxy-golang-org-prod/'),)


def _go_proxy_url(module, version, suffix):
    return ('https://proxy.golang.org/' + _go_escape(module) + '/@v/'
            + _go_escape(version) + suffix)


def _go_dependency_spec(locks):
    """Closed Go dependency declaration: go.mod requires and go.sum h1 pins."""
    if not isinstance(locks, dict) or 'go.mod' not in locks or set(locks) - {'go.mod', 'go.sum'}:
        raise RuntimeRefusal('unsupported_go_mod')
    module = _go_parse_mod(locks['go.mod'])
    checksums = _go_parse_sum(locks.get('go.sum'))
    if not module['requires']:
        # Pure-stdlib module: an absent or empty go.sum is valid and downloads nothing.
        return [], None
    if 'go.sum' not in locks or not locks['go.sum'].strip():
        raise RuntimeRefusal('missing_go_checksum')
    artifacts = []
    for path, version in module['requires']:
        entry = checksums.get((path, version), {})
        if 'zip' not in entry or 'mod' not in entry:
            raise RuntimeRefusal('missing_go_checksum')
        artifacts.append({
            'module': path,
            'version': version,
            'mod_h1': entry['mod'],
            'zip_h1': entry['zip'],
        })
    return artifacts, None


def _go_hash1(files):
    """Go dirhash.Hash1 over (filename, bytes) pairs or streamed digests."""
    rows = []
    for item in files:
        if len(item) == 2:
            name, data = item
            if not isinstance(data, bytes):
                raise RuntimeRefusal('invalid_go_zip_entry')
            digest = hashlib.sha256(data).hexdigest()
        else:
            name, digest, _size = item
            if not isinstance(digest, str) or re.fullmatch(r'[0-9a-f]{64}', digest) is None:
                raise RuntimeRefusal('invalid_go_zip_entry')
        if not isinstance(name, str) or '\n' in name or '\r' in name:
            raise RuntimeRefusal('invalid_go_zip_entry')
        rows.append((name, digest))
    rows.sort(key=lambda row: row[0])
    digest = hashlib.sha256(
        ''.join(digest + '  ' + name + '\n' for name, digest in rows).encode()
    ).digest()
    return 'h1:' + base64.b64encode(digest).decode()


def _go_zip_member_name(name):
    if not isinstance(name, str) or not name or len(name) > 4096:
        raise RuntimeRefusal('invalid_go_zip_entry')
    if name.startswith(('/', '\\')) or '\\' in name:
        raise RuntimeRefusal('invalid_go_zip_entry')
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise RuntimeRefusal('invalid_go_zip_entry')
    if any(part in ('', '.', '..') for part in name.split('/')):
        raise RuntimeRefusal('invalid_go_zip_entry')


def _check_zip_entry_budget(data, budget):
    """Bound ZIP central-directory entry count and size before ZipFile allocates."""
    import struct
    if len(data) < 22:
        raise RuntimeRefusal('invalid_go_zip_entry')
    tail_start = max(0, len(data) - 65557)
    pos = data.rfind(b'PK\x05\x06', tail_start)
    if pos < 0 or len(data) - pos < 22:
        raise RuntimeRefusal('invalid_go_zip_entry')
    entries_disk, entries_total, cd_size, cd_offset = struct.unpack_from('<HHII', data, pos + 8)
    has_zip64 = pos >= 20 and data[pos - 20:pos - 16] == b'PK\x06\x07'
    if (has_zip64 or entries_disk == 0xFFFF or entries_total == 0xFFFF
            or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF):
        if not has_zip64 or pos < 76:
            raise RuntimeRefusal('invalid_go_zip_entry')
        _, eocd64_offset, _ = struct.unpack_from('<IQI', data, pos - 16)
        if (eocd64_offset != pos - 76
                or data[eocd64_offset:eocd64_offset + 4] != b'PK\x06\x06'):
            raise RuntimeRefusal('invalid_go_zip_entry')
        entries_disk, entries_total, cd_size = struct.unpack_from('<QQQ', data, eocd64_offset + 24)
    remaining_members = budget.member_cap - budget.members_used
    if entries_total > remaining_members or entries_disk > remaining_members:
        raise RuntimeRefusal('extraction_budget_exceeded')
    if cd_size > len(data) or cd_size > max(budget.member_cap * 1024, 16 * 1024 * 1024):
        raise RuntimeRefusal('extraction_budget_exceeded')


def _go_zip_members(data, budget=None):
    """Validated regular zip members as (name, sha256, size), streamed."""
    budget = budget if budget is not None else _ExtractionBudget()
    _check_zip_entry_budget(data, budget)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = []
            seen = set()
            total = 0
            for info in archive.infolist():
                name = info.filename
                directory = info.is_dir() or name.endswith('/')
                if directory:
                    _go_zip_member_name(name.rstrip('/'))
                    budget.reserve(0, 1)
                    continue
                _go_zip_member_name(name)
                if name in seen:
                    raise RuntimeRefusal('invalid_go_zip_entry')
                seen.add(name)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise RuntimeRefusal('invalid_go_zip_entry')
                if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                    raise RuntimeRefusal('invalid_go_zip_entry')
                if info.file_size < 0:
                    raise RuntimeRefusal('invalid_go_zip_entry')
                total += info.file_size
                if total > _GO_MAX_ZIP_BYTES:
                    raise RuntimeRefusal('invalid_go_zip_entry')
                with archive.open(info) as source:
                    digest = _stream_member(
                        source, None, size=info.file_size, budget=budget,
                        refusal='invalid_go_zip_entry')
                members.append((name, digest, info.file_size))
            return members
    except RuntimeRefusal:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError):
        raise RuntimeRefusal('invalid_go_zip') from None


def _go_zip_hashes(data, module, version, budget=None):
    """Accept Go's prefix-stripped HashZip and the equivalent raw-member form."""
    members = _go_zip_members(data, budget=budget)
    hashes = {_go_hash1(members)}
    prefixes = {
        _go_escape(module) + '@' + _go_escape(version) + '/',
        module + '@' + version + '/',
    }
    for prefix in prefixes:
        if members and all(name.startswith(prefix) for name, _digest, _size in members):
            stripped = [(name[len(prefix):], digest, size)
                        for name, digest, size in members]
            if all(name for name, _digest, _size in stripped):
                hashes.add(_go_hash1(stripped))
    return hashes


def _go_test_selector(value):
    if not isinstance(value, str) or not value or len(value) > 512:
        raise RuntimeRefusal('invalid_go_test_selector')
    if value.startswith(('/', '~', '-')) or '\\' in value:
        raise RuntimeRefusal('invalid_go_test_selector')
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        raise RuntimeRefusal('invalid_go_test_selector')
    if any(meta in value for meta in ('&&', '||', ';', '|', '&', '<', '>', '`', '$(', '${')):
        raise RuntimeRefusal('invalid_go_test_selector')
    if value.endswith('.go'):
        if not value.endswith('_test.go') or '..' in value:
            raise RuntimeRefusal('invalid_go_test_selector')
        if any(part in ('', '..', '.git') for part in value.split('/')):
            raise RuntimeRefusal('invalid_go_test_selector')
        return value
    if value in {'.', './...', '...'}:
        return value
    relative = value[2:] if value.startswith('./') else value
    if not relative or relative.endswith('/'):
        raise RuntimeRefusal('invalid_go_test_selector')
    if any(part == '..' for part in relative.split('/')):
        raise RuntimeRefusal('invalid_go_test_selector')
    if '..' in relative and re.fullmatch(
            r'[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/\.\.\.', relative) is None:
        raise RuntimeRefusal('invalid_go_test_selector')
    if re.fullmatch(r'[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*(?:/\.\.\.)?', relative) is None:
        raise RuntimeRefusal('invalid_go_test_selector')
    return value


def _go_safe_run_pattern(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        return False
    if value.startswith('-') or '/' in value or '~' in value or '..' in value:
        return False
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        return False
    if any(char in value for char in ('`', ';', '&', '<', '>')):
        return False
    if '$(' in value or '${' in value:
        return False
    return True


def _go_test_arguments(args):
    """Parse closed `go test` flags/selectors; return (flags, selectors)."""
    flags = []
    selectors = []
    index = 0
    while index < len(args):
        argument = args[index]
        if argument in {'-json', '-v', '-count=1'}:
            if argument not in flags:
                flags.append(argument)
            index += 1
            continue
        if argument == '-run' or argument.startswith('-run='):
            if argument == '-run':
                index += 1
                if index >= len(args):
                    raise RuntimeRefusal('unsupported_go_test_option')
                pattern = args[index]
            else:
                pattern = argument.split('=', 1)[1]
            if not _go_safe_run_pattern(pattern):
                raise RuntimeRefusal('unsupported_go_test_option')
            flags.extend(['-run', pattern])
            index += 1
            continue
        if argument.startswith('-'):
            raise RuntimeRefusal('unsupported_go_test_option')
        selectors.append(_go_test_selector(argument))
        index += 1
    if not selectors:
        raise RuntimeRefusal('explicit_test_paths_required')
    return flags, selectors


def go_test_selectors(argv):
    """Selectors from a `go test` argv (canonical -json form included)."""
    if not isinstance(argv, list) or len(argv) < 2 or argv[:2] != ['go', 'test']:
        raise RuntimeRefusal('unsupported_profile_command')
    return list(_go_test_arguments(list(argv[2:]))[1])


def go_test_files(root, selectors):
    """Expand validated Go selectors to the repository's *_test.go files."""
    root = Path(root)
    names = set()
    for selector in selectors:
        _go_test_selector(selector)
        if selector.endswith('_test.go'):
            target = root / selector
            if target.is_file() and not target.is_symlink():
                names.add(selector)
            continue
        if selector in {'.', './...', '...'}:
            prefix, recursive = '', True
        elif selector.endswith('/...'):
            prefix, recursive = selector[:-4], True
        else:
            prefix, recursive = selector, False
        if prefix.startswith('./'):
            prefix = prefix[2:]
        prefix = prefix.strip('/')
        base = root / prefix if prefix else root
        if not base.is_dir():
            continue
        candidates = base.rglob('*_test.go') if recursive else base.glob('*_test.go')
        for path in candidates:
            if path.is_file() and not path.is_symlink():
                names.add(path.relative_to(root).as_posix())
    return sorted(names)


def _go_structured_test_argv(cfg, candidate, report_path):
    if not isinstance(cfg, dict) or cfg.get('profile_id') != _GO_PROFILE_ID:
        raise RuntimeRefusal('unsupported_profile_command')
    argv = cfg.get('argv')
    if not isinstance(argv, list) or len(argv) < 2 or argv[:2] != ['go', 'test']:
        raise RuntimeRefusal('unsupported_profile_command')
    flags, selectors = _go_test_arguments(argv[2:])
    return ['go', 'test', '-json'] + [flag for flag in flags if flag != '-json'] + selectors, 'go-json'


def _go_json_outcomes(raw):
    if isinstance(raw, bytes):
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            return None
    elif isinstance(raw, str):
        text = raw
    else:
        return None
    packages = {}
    tests = {}
    final = False
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            return None
        if not isinstance(event, dict):
            return None
        action = event.get('Action')
        if action not in {'start', 'run', 'pause', 'cont', 'pass', 'bench', 'fail', 'output', 'skip'}:
            return None
        package = event.get('Package')
        test = event.get('Test')
        if action in {'pass', 'fail', 'skip'}:
            if not isinstance(package, str) or not package:
                return None
            if test is None:
                packages[package] = action
            else:
                if not isinstance(test, str) or not test:
                    return None
                tests[(package, test)] = action
            final = True
        elif action in {'start', 'run', 'pause', 'cont'}:
            if not isinstance(package, str) or not package:
                return None
            if test is not None and (not isinstance(test, str) or not test):
                return None
        elif action == 'output':
            if not isinstance(event.get('Output', ''), str):
                return None
        elif action == 'bench':
            if not isinstance(package, str) or not package:
                return None
    if not final:
        return None
    return {'packages': packages, 'tests': tests}


def go_test_counts(raw):
    """Final package/test action counts from `go test -json` NDJSON."""
    outcomes = _go_json_outcomes(raw)
    if outcomes is None:
        return None
    packages = outcomes['packages']
    tests = outcomes['tests']
    return {
        'packages': len(packages),
        'package_pass': sum(action == 'pass' for action in packages.values()),
        'package_fail': sum(action == 'fail' for action in packages.values()),
        'package_skip': sum(action == 'skip' for action in packages.values()),
        'tests': len(tests),
        'test_pass': sum(action == 'pass' for action in tests.values()),
        'test_fail': sum(action == 'fail' for action in tests.values()),
        'test_skip': sum(action == 'skip' for action in tests.values()),
    }


def _go_structured_result(raw):
    outcomes = _go_json_outcomes(raw)
    if outcomes is None:
        return 'setup'
    test_actions = set(outcomes['tests'].values())
    package_actions = set(outcomes['packages'].values())
    if 'fail' in test_actions:
        return 'assertion'
    if 'fail' in package_actions:
        # Build/TestMain/package failure has no Test key; it is not a red assertion.
        return 'setup'
    if 'pass' in test_actions:
        return 'pass'
    return 'setup'


# Candidate-side driver for Graded plain `go test -json` commands. The verifier
# executes the same static binary with --bridge; the candidate runs the actual
# test. It is built offline during the install phase from stdlib-only source.
CANDIDATE_GO_DRIVER_SOURCE = r'''package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type driverSpec struct {
	Argv []string `json:"argv"`
	Kind string   `json:"kind"`
}

type driverPayload struct {
	Returncode int     `json:"returncode"`
	Stdout     string  `json:"stdout"`
	Stderr     string  `json:"stderr"`
	Report     *string `json:"report"`
}

type capState struct {
	sync.Mutex
	total    int
	cap      int
	exceeded bool
	cmd      *exec.Cmd
}

type capWriter struct {
	state *capState
	buf   bytes.Buffer
}

func (writer *capWriter) Write(block []byte) (int, error) {
	state := writer.state
	state.Lock()
	defer state.Unlock()
	if state.exceeded {
		return len(block), nil
	}
	state.total += len(block)
	if state.total > state.cap {
		state.exceeded = true
		if state.cmd.Process != nil {
			_ = syscall.Kill(-state.cmd.Process.Pid, syscall.SIGKILL)
		}
		return len(block), nil
	}
	return writer.buf.Write(block)
}

func emit(payload driverPayload) {
	data, err := json.Marshal(payload)
	if err != nil {
		os.Exit(2)
	}
	_, _ = os.Stdout.Write(append(data, '\n'))
}

func runDirect(spec driverSpec, timeoutS int, capBytes int) driverPayload {
	if len(spec.Argv) == 0 || spec.Kind != "go-json" {
		return driverPayload{Returncode: 128, Stderr: "invalid_candidate_driver_request"}
	}
	for _, value := range spec.Argv {
		if value == "" {
			return driverPayload{Returncode: 128, Stderr: "invalid_candidate_driver_request"}
		}
	}
	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	state := &capState{cap: capBytes, cmd: cmd}
	stdout := &capWriter{state: state}
	stderr := &capWriter{state: state}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return driverPayload{Returncode: 127, Stderr: err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(time.Duration(timeoutS) * time.Second)
	defer timer.Stop()
	timedOut := false
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		waitErr = <-done
	}
	code := 0
	if timedOut {
		code = 124
	} else if state.exceeded {
		code = 125
	} else if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
			if code < 0 {
				code = 128
			}
		} else {
			code = 127
		}
	}
	payload := driverPayload{Returncode: code, Stdout: "", Stderr: stderr.buf.String()}
	if !timedOut && !state.exceeded {
		report := stdout.buf.String()
		payload.Report = &report
	}
	return payload
}

func bridgeLine(conn net.Conn, limit int) ([]byte, error) {
	var data bytes.Buffer
	block := make([]byte, 4096)
	for {
		count, err := conn.Read(block)
		if count > 0 {
			if data.Len()+count > limit {
				return nil, fmt.Errorf("candidate_response_limit")
			}
			data.Write(block[:count])
			if bytes.IndexByte(data.Bytes(), '\n') >= 0 {
				return data.Bytes(), nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func runBridge(specJSON string, timeoutS int, capBytes int) {
	request := map[string]interface{}{
		"argv":       []string{os.Args[0], specJSON, strconv.Itoa(timeoutS), strconv.Itoa(capBytes)},
		"timeout_s":  timeoutS,
	}
	data, err := json.Marshal(request)
	if err != nil {
		os.Exit(2)
	}
	conn, err := net.DialTimeout("unix", "/ormas/bridge/socket", time.Duration(timeoutS+5)*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ormas-go-candidate:", err)
		os.Exit(2)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(timeoutS+5) * time.Second))
	if _, err := conn.Write(append(data, '\n')); err != nil {
		os.Exit(2)
	}
	raw, err := bridgeLine(conn, 1500000)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ormas-go-candidate:", err)
		os.Exit(2)
	}
	var response struct {
		Error      string `json:"error"`
		Returncode int    `json:"returncode"`
		Output     string `json:"output"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		os.Exit(2)
	}
	if response.Error != "" {
		fmt.Fprintln(os.Stderr, "ormas-go-candidate:", response.Error)
		os.Exit(2)
	}
	output, err := base64.StdEncoding.DecodeString(response.Output)
	if err != nil {
		os.Exit(2)
	}
	_, _ = os.Stdout.Write(output)
	if response.Returncode == 0 {
		os.Exit(0)
	}
	if response.Returncode == 1 {
		os.Exit(1)
	}
	os.Exit(2)
}

func main() {
	if len(os.Args) < 4 {
		os.Exit(2)
	}
	timeoutS, err := strconv.Atoi(os.Args[2])
	if err != nil || timeoutS < 1 {
		os.Exit(2)
	}
	capBytes, err := strconv.Atoi(os.Args[3])
	if err != nil || capBytes < 1 {
		os.Exit(2)
	}
	if len(os.Args) > 4 && os.Args[4] == "--bridge" {
		runBridge(os.Args[1], timeoutS, capBytes)
		return
	}
	var spec driverSpec
	if err := json.Unmarshal([]byte(os.Args[1]), &spec); err != nil {
		os.Exit(2)
	}
	payload := runDirect(spec, timeoutS, capBytes)
	emit(payload)
	if payload.Returncode == 0 {
		os.Exit(0)
	}
	if payload.Returncode == 1 {
		os.Exit(1)
	}
	os.Exit(2)
}
'''


def _go_fetch_dependencies(cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session, extraction=None):
    extraction = extraction if extraction is not None else _ExtractionBudget(cfg)
    used = 0
    proxy = artifacts / 'goproxy'
    proxy.mkdir(parents=True, exist_ok=True)
    (artifacts / 'go_driver.go').write_text(CANDIDATE_GO_DRIVER_SOURCE)
    for artifact in spec:
        module = artifact['module']
        version = artifact['version']
        escaped_version = _go_escape(version)
        target_dir = proxy / _go_escape(module) / '@v'
        target_dir.mkdir(parents=True, exist_ok=True)
        for suffix in ('.mod', '.info', '.zip'):
            target = target_dir / (escaped_version + suffix)
            used += _download(_go_proxy_url(module, version, suffix), target,
                              hosts={'proxy.golang.org'}, deadline=deadline,
                              budget=budget - used, session=session,
                              redirect_allowed_prefixes=_GO_PROXY_REDIRECT_PREFIXES)
        mod_bytes = (target_dir / (escaped_version + '.mod')).read_bytes()
        if _go_hash1([('go.mod', mod_bytes)]) != artifact['mod_h1']:
            raise RuntimeRefusal('dependency_integrity_failed')
        zip_bytes = (target_dir / (escaped_version + '.zip')).read_bytes()
        if artifact['zip_h1'] not in _go_zip_hashes(zip_bytes, module, version, budget=extraction):
            raise RuntimeRefusal('dependency_integrity_failed')
    return used


# --- linux-cargo-test-v1: closed Cargo.lock v3/v4 parsing, verified offline vendor ---
_CARGO_PROFILE_ID = 'linux-cargo-test-v1'
_CARGO_LOCK_FORMAT = 'cargo-lock-v3'
_CARGO_REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
_CARGO_DOWNLOAD_HOST = 'static.crates.io'
_CARGO_MAX_LOCK_BYTES = 4 * 1024 * 1024
_CARGO_MAX_MANIFEST_BYTES = 1024 * 1024
_CARGO_MAX_PACKAGES = 8192
_CARGO_MAX_CRATE_BYTES = 128 * 1024 * 1024
_CARGO_MAX_CRATE_MEMBER_BYTES = 64 * 1024 * 1024
_CARGO_MAX_UNPACK_BYTES = 512 * 1024 * 1024
_CARGO_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]*')
_CARGO_VERSION_RE = re.compile(
    r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?')
_CARGO_CHECKSUM_RE = re.compile(r'[0-9a-f]{64}')
_CARGO_TEST_RESULT_RE = re.compile(
    r'^test result: (ok|FAILED)\. ([0-9]+) passed; ([0-9]+) failed; '
    r'([0-9]+) ignored;(?: [0-9]+ measured;)?(?: [0-9]+ filtered out;)?.*$')


class _TomlError(ValueError):
    pass


class _TomlParser:
    """Strict TOML subset for Cargo manifests/locks; stdlib-only, Python 3.10+."""

    _BARE_KEY = frozenset(
        'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-')
    _DIGITS = frozenset('0123456789')

    def __init__(self, text):
        self.text = text
        self.length = len(text)
        self.pos = 0
        self.root = {}
        self.current = self.root
        self.explicit_tables = set()
        self.array_tables = set()
        self.dotted_tables = set()
        self.inline_tables = set()

    def error(self, message='invalid TOML'):
        raise _TomlError(message)

    def peek(self):
        return self.text[self.pos] if self.pos < self.length else ''

    def startswith(self, value):
        return self.text.startswith(value, self.pos)

    def skip_space(self, *, newlines):
        while self.pos < self.length:
            char = self.text[self.pos]
            if char in ' \t':
                self.pos += 1
                continue
            if char == '\r':
                if self.pos + 1 < self.length and self.text[self.pos + 1] == '\n':
                    if not newlines:
                        return
                    self.pos += 2
                    continue
                self.error()
            if char == '\n':
                if not newlines:
                    return
                self.pos += 1
                continue
            if char == '#':
                end = self.text.find('\n', self.pos)
                self.pos = self.length if end < 0 else end + (1 if newlines else 0)
                if not newlines and end >= 0:
                    return
                continue
            return

    def skip_comment_to_eol(self):
        if self.peek() == '#':
            end = self.text.find('\n', self.pos)
            self.pos = self.length if end < 0 else end

    def parse_key(self):
        parts = []
        while True:
            self.skip_space(newlines=False)
            char = self.peek()
            if char in ('"', "'"):
                part = self.parse_string()
            else:
                start = self.pos
                while self.peek() and self.peek() in self._BARE_KEY:
                    self.pos += 1
                if start == self.pos:
                    self.error()
                part = self.text[start:self.pos]
            if not part:
                self.error()
            parts.append(part)
            self.skip_space(newlines=False)
            if self.peek() != '.':
                return parts
            self.pos += 1

    def parse_string(self):
        if self.startswith('"""'):
            return self.parse_multiline_string('"""')
        if self.startswith("'''"):
            return self.parse_multiline_string("'''")
        quote = self.peek()
        if quote not in ('"', "'"):
            self.error()
        self.pos += 1
        out = []
        while self.pos < self.length:
            char = self.peek()
            if char == quote:
                self.pos += 1
                return ''.join(out)
            if char in '\r\n' or ord(char) == 0x7f or (ord(char) < 0x20 and char != '\t'):
                self.error()
            if quote == '"' and char == '\\':
                out.append(self.parse_escape())
                continue
            out.append(char)
            self.pos += 1
        self.error()

    def parse_escape(self):
        self.pos += 1
        if self.pos >= self.length:
            self.error()
        char = self.peek()
        self.pos += 1
        simple = {
            '"': '"', '\\': '\\', 'b': '\b', 't': '\t', 'n': '\n',
            'f': '\f', 'r': '\r',
        }
        if char in simple:
            return simple[char]
        if char in ('u', 'U'):
            count = 4 if char == 'u' else 8
            digits = self.text[self.pos:self.pos + count]
            if len(digits) != count or any(c not in '0123456789abcdefABCDEF' for c in digits):
                self.error()
            self.pos += count
            value = int(digits, 16)
            if value > 0x10ffff or 0xd800 <= value <= 0xdfff:
                self.error()
            return chr(value)
        self.error()

    def parse_multiline_string(self, delimiter):
        quote = delimiter[0]
        self.pos += 3
        if self.peek() == '\r':
            self.pos += 1
            if self.peek() != '\n':
                self.error()
            self.pos += 1
        elif self.peek() == '\n':
            self.pos += 1
        out = []
        while self.pos < self.length:
            if self.startswith(delimiter):
                self.pos += 3
                return ''.join(out)
            char = self.peek()
            if char == '\r':
                self.pos += 1
                if self.peek() != '\n':
                    self.error()
                out.append('\n')
                self.pos += 1
                continue
            if quote == '"' and char == '\\':
                if self.text[self.pos + 1:self.pos + 2] in ('\n', '\r'):
                    self.pos += 1
                    if self.peek() == '\r':
                        self.pos += 1
                        if self.peek() != '\n':
                            self.error()
                    if self.peek() == '\n':
                        self.pos += 1
                    while True:
                        save = self.pos
                        self.skip_space(newlines=True)
                        if self.peek() in ('', '\n', '\r'):
                            continue
                        self.pos = save
                        break
                    continue
                out.append(self.parse_escape())
                continue
            if ord(char) == 0x7f or (ord(char) < 0x20 and char not in '\t\n'):
                self.error()
            out.append(char)
            self.pos += 1
        self.error()

    def parse_value(self, *, nested):
        self.skip_space(newlines=nested)
        char = self.peek()
        if char in ('"', "'"):
            return self.parse_string()
        if char == '[':
            return self.parse_array()
        if char == '{':
            return self.parse_inline_table()
        start = self.pos
        while self.peek() and self.peek() not in ' \t\r\n#,]}':
            self.pos += 1
        token = self.text[start:self.pos]
        if token == 'true':
            return True
        if token == 'false':
            return False
        if not token:
            self.error()
        if token[0] in '+-':
            sign = token[0]
            digits = token[1:]
        else:
            sign = ''
            digits = token
        if not digits or any(c not in self._DIGITS and c != '_' for c in digits):
            self.error()
        if digits.startswith('_') or digits.endswith('_') or '__' in digits:
            self.error()
        normalized = digits.replace('_', '')
        if not normalized.isdigit():
            self.error()
        if len(normalized) > 1 and normalized[0] == '0':
            self.error()
        try:
            return int(sign + normalized)
        except ValueError:
            self.error()

    def parse_array(self):
        self.pos += 1
        values = []
        while True:
            self.skip_space(newlines=True)
            if self.peek() == ']':
                self.pos += 1
                return values
            values.append(self.parse_value(nested=True))
            self.skip_space(newlines=True)
            if self.peek() == ',':
                self.pos += 1
                continue
            if self.peek() == ']':
                self.pos += 1
                return values
            self.error()

    def parse_inline_table(self):
        self.pos += 1
        table = {}
        self.skip_space(newlines=False)
        if self.peek() == '}':
            self.pos += 1
            return table
        while True:
            path = self.parse_key()
            self.skip_space(newlines=False)
            if self.peek() != '=':
                self.error()
            self.pos += 1
            value = self.parse_value(nested=False)
            self.assign(table, path, value)
            self.skip_space(newlines=False)
            if self.peek() == '}':
                self.pos += 1
                return table
            if self.peek() != ',':
                self.error()
            self.pos += 1
            self.skip_space(newlines=False)

    def assign(self, table, path, value, *, dotted=True):
        for part in path[:-1]:
            child = table.get(part)
            if child is None:
                child = {}
                table[part] = child
                if dotted:
                    self.dotted_tables.add(id(child))
            elif id(child) in self.inline_tables or not isinstance(child, dict):
                self.error()
            table = child
        if path[-1] in table:
            self.error()
        if isinstance(value, dict):
            self.inline_tables.add(id(value))
        table[path[-1]] = value

    def descend_table(self, path, *, array):
        table = self.root
        walked = []
        for part in path[:-1]:
            walked.append(part)
            child = table.get(part)
            if child is None:
                child = {}
                table[part] = child
            elif isinstance(child, list):
                if tuple(walked) not in self.array_tables or not child:
                    self.error()
                child = child[-1]
            elif id(child) in self.inline_tables or not isinstance(child, dict):
                self.error()
            table = child
        leaf = path[-1]
        walked.append(leaf)
        key = tuple(walked)
        if array:
            existing = table.get(leaf)
            if existing is None:
                existing = []
                table[leaf] = existing
                self.array_tables.add(key)
            elif key not in self.array_tables or not isinstance(existing, list):
                self.error()
            child = {}
            existing.append(child)
            return child
        if key in self.array_tables:
            self.error()
        existing = table.get(leaf)
        if existing is None:
            existing = {}
            table[leaf] = existing
        elif isinstance(existing, list) or not isinstance(existing, dict):
            self.error()
        if id(existing) in self.dotted_tables or id(existing) in self.inline_tables:
            self.error()
        if id(existing) in self.explicit_tables:
            self.error()
        self.explicit_tables.add(id(existing))
        return existing

    def parse_header(self):
        if self.startswith('[['):
            self.pos += 2
            path = self.parse_key()
            self.skip_space(newlines=False)
            if not self.startswith(']]'):
                self.error()
            self.pos += 2
            self.current = self.descend_table(path, array=True)
            return
        self.pos += 1
        path = self.parse_key()
        self.skip_space(newlines=False)
        if self.peek() != ']':
            self.error()
        self.pos += 1
        self.current = self.descend_table(path, array=False)

    def parse(self):
        while True:
            self.skip_space(newlines=True)
            if self.pos >= self.length:
                return self.root
            if self.peek() == '[':
                self.parse_header()
            else:
                path = self.parse_key()
                self.skip_space(newlines=False)
                if self.peek() != '=':
                    self.error()
                self.pos += 1
                value = self.parse_value(nested=False)
                self.assign(self.current, path, value)
            self.skip_space(newlines=False)
            self.skip_comment_to_eol()
            if self.pos >= self.length:
                return self.root
            if self.peek() == '\r':
                self.pos += 1
                if self.peek() != '\n':
                    self.error()
            if self.peek() == '\n':
                self.pos += 1
                continue
            self.error()


def _toml_loads(text):
    if not isinstance(text, str):
        raise _TomlError('invalid TOML')
    return _TomlParser(text).parse()


def _cargo_toml(raw, *, kind):
    if kind == 'manifest':
        refusal, limit = 'unsupported_cargo_manifest', _CARGO_MAX_MANIFEST_BYTES
    else:
        refusal, limit = 'unsupported_cargo_lock', _CARGO_MAX_LOCK_BYTES
    if not isinstance(raw, bytes) or not raw or len(raw) > limit:
        raise RuntimeRefusal(refusal)
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise RuntimeRefusal(refusal) from None
    if text.startswith('\ufeff') or '\x00' in text:
        raise RuntimeRefusal(refusal)
    try:
        value = _toml_loads(text)
    except (TypeError, ValueError):
        raise RuntimeRefusal(refusal) from None
    if not isinstance(value, dict):
        raise RuntimeRefusal(refusal)
    return value


def _cargo_safe_relative(value, *, directory=False):
    if not isinstance(value, str) or not value or len(value) > 1024:
        return False
    if value.startswith(('/', '~')) or '\\' in value or '\x00' in value:
        return False
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        return False
    parts = value.split('/')
    if any(part in ('', '..', '.git') for part in parts):
        return False
    if directory:
        return all(part != '..' for part in parts)
    return '..' not in parts


def _cargo_dependency_paths(table, paths):
    if not isinstance(table, dict):
        raise RuntimeRefusal('unsupported_cargo_manifest')
    for name, requirement in table.items():
        if not isinstance(name, str) or _CARGO_NAME_RE.fullmatch(name) is None:
            raise RuntimeRefusal('unsupported_cargo_manifest')
        if isinstance(requirement, str):
            if not requirement or len(requirement) > 512:
                raise RuntimeRefusal('unsupported_cargo_manifest')
            continue
        if not isinstance(requirement, dict):
            raise RuntimeRefusal('unsupported_cargo_manifest')
        if 'git' in requirement:
            raise RuntimeRefusal('unsupported_cargo_source')
        if 'path' in requirement:
            path = requirement['path']
            if not _cargo_safe_relative(path, directory=True):
                raise RuntimeRefusal('invalid_cargo_path')
            paths.add(path)
        registry = requirement.get('registry')
        if registry is not None and registry != 'crates-io':
            raise RuntimeRefusal('unsupported_cargo_source')
        if 'version' in requirement and (
                not isinstance(requirement['version'], str)
                or not requirement['version'] or len(requirement['version']) > 512):
            raise RuntimeRefusal('unsupported_cargo_manifest')


def _cargo_manifest_paths(raw, *, include_workspace=False):
    """Validate source declarations; return in-repo path dependencies (and workspace members)."""
    manifest = _cargo_toml(raw, kind='manifest')
    paths = set()
    workspace_paths = set()
    for key in ('dependencies', 'dev-dependencies', 'build-dependencies'):
        _cargo_dependency_paths(manifest.get(key, {}), paths)
    workspace = manifest.get('workspace', {})
    if not isinstance(workspace, dict):
        raise RuntimeRefusal('unsupported_cargo_manifest')
    _cargo_dependency_paths(workspace.get('dependencies', {}), paths)
    for section in ('members', 'exclude'):
        values = workspace.get(section, [])
        if not isinstance(values, list) or any(
                not _cargo_safe_relative(value, directory=True) for value in values):
            raise RuntimeRefusal('invalid_cargo_path')
        if section == 'members':
            workspace_paths.update(values)
    target = manifest.get('target', {})
    if not isinstance(target, dict):
        raise RuntimeRefusal('unsupported_cargo_manifest')
    for table in target.values():
        if not isinstance(table, dict):
            raise RuntimeRefusal('unsupported_cargo_manifest')
        for key in ('dependencies', 'dev-dependencies', 'build-dependencies'):
            _cargo_dependency_paths(table.get(key, {}), paths)
    for section in ('patch', 'replace', 'source'):
        if manifest.get(section):
            raise RuntimeRefusal('unsupported_cargo_source')
    return paths | workspace_paths if include_workspace else paths


def _cargo_validate_checkout_paths(candidate, raw):
    """Path/workspace dependencies must stay inside the checkout and exist."""
    root = Path(candidate).resolve()
    for relative in _cargo_manifest_paths(raw, include_workspace=True):
        if any(char in relative for char in '*?['):
            targets = list(root.glob(relative))
            if not targets:
                raise RuntimeRefusal('invalid_cargo_path')
        else:
            targets = [root / relative]
        for target in targets:
            if target.is_symlink() or not target.is_dir():
                raise RuntimeRefusal('invalid_cargo_path')
            try:
                target.resolve().relative_to(root)
            except (OSError, ValueError):
                raise RuntimeRefusal('invalid_cargo_path') from None
            if not (target / 'Cargo.toml').is_file():
                raise RuntimeRefusal('invalid_cargo_path')


def _cargo_lock_dependency(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise RuntimeRefusal('unsupported_cargo_lock')
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise RuntimeRefusal('unsupported_cargo_lock')
    match = re.fullmatch(r'([^ ]+)(?: ([^ ]+))?(?: \((.+)\))?', value)
    if match is None:
        raise RuntimeRefusal('unsupported_cargo_lock')
    name, version, source = match.groups()
    if _CARGO_NAME_RE.fullmatch(name) is None:
        raise RuntimeRefusal('unsupported_cargo_lock')
    if version is not None and _CARGO_VERSION_RE.fullmatch(version) is None:
        raise RuntimeRefusal('unsupported_cargo_lock')
    if source is not None and source != _CARGO_REGISTRY:
        raise RuntimeRefusal('unsupported_cargo_source')
    return name, version, source


def _cargo_dependency_spec(locks):
    """Closed Cargo dependency declaration: Cargo.toml sources + Cargo.lock pins."""
    if not isinstance(locks, dict):
        raise RuntimeRefusal('unsupported_cargo_lock')
    if 'Cargo.toml' not in locks:
        raise RuntimeRefusal('missing_cargo_manifest')
    if 'Cargo.lock' not in locks:
        raise RuntimeRefusal('missing_cargo_lock')
    if set(locks) != {'Cargo.toml', 'Cargo.lock'}:
        raise RuntimeRefusal('unsupported_cargo_lock')
    path_dependencies = _cargo_manifest_paths(locks['Cargo.toml'])
    lock = _cargo_toml(locks['Cargo.lock'], kind='lock')
    if set(lock) - {'version', 'package', 'metadata'}:
        raise RuntimeRefusal('unsupported_cargo_lock')
    if type(lock.get('version')) is not int or lock['version'] not in {3, 4}:
        raise RuntimeRefusal('unsupported_cargo_lock')
    if lock.get('metadata'):
        # Legacy metadata may not introduce a second, unverified checksum source.
        metadata = lock['metadata']
        if not isinstance(metadata, dict) or any(
                not isinstance(key, str) or not key.startswith('checksum ')
                or not isinstance(value, str)
                or _CARGO_CHECKSUM_RE.fullmatch(value) is None
                for key, value in metadata.items()):
            raise RuntimeRefusal('unsupported_cargo_lock')
    packages = lock.get('package')
    if not isinstance(packages, list) or not packages or len(packages) > _CARGO_MAX_PACKAGES:
        raise RuntimeRefusal('unsupported_cargo_lock')
    artifacts = []
    seen = set()
    local_packages = set()
    for entry in packages:
        if not isinstance(entry, dict) or set(entry) - {'name', 'version', 'source', 'checksum', 'dependencies'}:
            raise RuntimeRefusal('unsupported_cargo_lock')
        name, version = entry.get('name'), entry.get('version')
        if (not isinstance(name, str) or _CARGO_NAME_RE.fullmatch(name) is None
                or not isinstance(version, str)
                or _CARGO_VERSION_RE.fullmatch(version) is None):
            raise RuntimeRefusal('unsupported_cargo_lock')
        source = entry.get('source')
        checksum = entry.get('checksum')
        dependencies = entry.get('dependencies', [])
        if not isinstance(dependencies, list):
            raise RuntimeRefusal('unsupported_cargo_lock')
        for dependency in dependencies:
            _cargo_lock_dependency(dependency)
        if source is None:
            if checksum is not None:
                raise RuntimeRefusal('invalid_cargo_checksum')
            local_packages.add(name)
            continue
        if not isinstance(source, str) or source != _CARGO_REGISTRY:
            raise RuntimeRefusal('unsupported_cargo_source')
        if checksum is None:
            raise RuntimeRefusal('missing_cargo_checksum')
        if not isinstance(checksum, str) or _CARGO_CHECKSUM_RE.fullmatch(checksum) is None:
            raise RuntimeRefusal('invalid_cargo_checksum')
        identity = (name, version, source)
        if identity in seen:
            raise RuntimeRefusal('unsupported_cargo_lock')
        seen.add(identity)
        artifacts.append({'name': name, 'version': version, 'checksum': checksum})
    if path_dependencies and not local_packages:
        raise RuntimeRefusal('unsupported_cargo_lock')
    return artifacts, None


def _cargo_crate_url(name, version):
    if _CARGO_NAME_RE.fullmatch(name or '') is None or _CARGO_VERSION_RE.fullmatch(version or '') is None:
        raise RuntimeRefusal('invalid_cargo_crate')
    return 'https://' + _CARGO_DOWNLOAD_HOST + '/crates/' + name + '/' + name + '-' + version + '.crate'


def _cargo_extract_crate(data, destination, *, name, version, checksum, budget=None):
    budget = budget if budget is not None else _ExtractionBudget()
    if len(data) > _CARGO_MAX_CRATE_BYTES:
        raise RuntimeRefusal('invalid_cargo_crate')
    prefix = name + '-' + version + '/'
    files = {}
    total = 0
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    try:
        archive = tarfile.open(
            fileobj=io.BytesIO(data), mode='r|gz',
            tarinfo=_make_bounded_tarinfo(budget))
    except (OSError, tarfile.TarError):
        raise RuntimeRefusal('invalid_cargo_crate') from None
    with archive:
        for member in _iter_tar_stream(archive, 'invalid_cargo_crate'):
            if member.isdir():
                budget.reserve(0, 1)
                continue
            if not member.isfile() or member.issym() or member.islnk():
                raise RuntimeRefusal('invalid_cargo_crate')
            if not member.name.startswith(prefix):
                raise RuntimeRefusal('invalid_cargo_crate')
            relative = member.name[len(prefix):]
            if not _cargo_safe_relative(relative):
                raise RuntimeRefusal('invalid_cargo_crate')
            if member.size < 0 or member.size > _CARGO_MAX_CRATE_MEMBER_BYTES:
                raise RuntimeRefusal('invalid_cargo_crate')
            total += member.size
            if total > _CARGO_MAX_UNPACK_BYTES:
                raise RuntimeRefusal('invalid_cargo_crate')
            if relative == '.cargo-checksum.json':
                budget.reserve(member.size, 1)
                continue
            try:
                source = archive.extractfile(member)
            except (OSError, tarfile.TarError):
                raise RuntimeRefusal('invalid_cargo_crate') from None
            fd, temporary = _temporary_member(destination)
            try:
                with os.fdopen(fd, 'wb') as output:
                    digest = _stream_member(
                        source, output, size=member.size, budget=budget,
                        refusal='invalid_cargo_crate')
                _commit_member(
                    temporary, destination / relative,
                    0o755 if member.mode & 0o111 else 0o644)
            except Exception:
                try:
                    temporary.unlink()
                except OSError:
                    pass
                raise
            files[relative] = digest
    if 'Cargo.toml' not in files:
        raise RuntimeRefusal('invalid_cargo_crate')
    (destination / '.cargo-checksum.json').write_text(json.dumps(
        {'files': files, 'package': checksum}, sort_keys=True, separators=(',', ':')))


def _cargo_fetch_dependencies(cfg, spec, clean_manifest, raw_locks, artifacts, deadline, budget, session, candidate=None, extraction=None):
    extraction = extraction if extraction is not None else _ExtractionBudget(cfg)
    used = 0
    vendor = artifacts / 'cargo-vendor'
    vendor.mkdir(parents=True, exist_ok=True)
    (artifacts / 'cargo_driver.rs').write_text(CANDIDATE_CARGO_DRIVER_SOURCE)
    config = (
        '[source.crates-io]\n'
        'replace-with = "vendored-sources"\n\n'
        '[source.vendored-sources]\n'
        'directory = "/work/.ormas-cargo-vendor"\n\n'
        '[build]\n'
        'jobs = 2\n'
        'target-dir = "/tmp/ormas-cargo-target"\n\n'
        '[net]\n'
        'offline = true\n'
    )
    (artifacts / 'cargo_config.toml').write_text(config)
    if candidate is not None:
        candidate = Path(candidate)
        _cargo_validate_checkout_paths(candidate, raw_locks['Cargo.toml'])
    if not spec:
        return used
    names = {}
    for artifact in spec:
        names[artifact['name']] = names.get(artifact['name'], 0) + 1
    for index, artifact in enumerate(spec):
        name, version = artifact['name'], artifact['version']
        target = artifacts / ('cargo-crate-' + str(index) + '.crate')
        used += _download(_cargo_crate_url(name, version), target,
                          hosts={_CARGO_DOWNLOAD_HOST}, deadline=deadline,
                          budget=budget - used, session=session)
        data = target.read_bytes()
        if len(data) > _CARGO_MAX_CRATE_BYTES:
            raise RuntimeRefusal('invalid_cargo_crate')
        if hashlib.sha256(data).hexdigest() != artifact['checksum']:
            raise RuntimeRefusal('dependency_integrity_failed')
        directory = name if names[name] == 1 else name + '-' + version
        _cargo_extract_crate(data, vendor / directory, name=name, version=version,
                             checksum=artifact['checksum'], budget=extraction)
        target.unlink()
    return used


def _cargo_test_selector(value):
    if not isinstance(value, str) or not value or len(value) > 512:
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if value.startswith(('/', '~', '-')) or '\\' in value:
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if any(meta in value for meta in ('&&', '||', ';', '|', '&', '<', '>', '`', '$(', '${')):
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if value in {'tests', 'src'}:
        return value
    if '..' in value.split('/') or any(part in ('', '.', '.git') for part in value.split('/')):
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if not value.endswith('.rs'):
        raise RuntimeRefusal('invalid_cargo_test_selector')
    if not (value.startswith('tests/') or value.startswith('src/')):
        raise RuntimeRefusal('invalid_cargo_test_selector')
    return value


def _cargo_test_arguments(args):
    """Parse closed `cargo test` options; return (options, selectors, harness)."""
    options = []
    selectors = []
    harness = []
    index = 0
    positional = None
    after_dashdash = False
    while index < len(args):
        argument = args[index]
        if after_dashdash:
            harness.append(argument)
            index += 1
            continue
        if argument == '--':
            after_dashdash = True
            index += 1
            continue
        if argument in {'--offline', '--locked', '--frozen', '--message-format=json'}:
            index += 1
            continue
        if argument in {'--no-fail-fast', '--workspace', '--all-features', '--no-default-features',
                        '--lib', '--bins', '--tests'}:
            if argument in {'--lib', '--bins', '--tests'}:
                selector = {'--lib': 'src/lib.rs', '--bins': 'src/main.rs', '--tests': 'tests'}[argument]
                if selector not in selectors:
                    selectors.append(selector)
            if argument not in options:
                options.append(argument)
            index += 1
            continue
        if argument in {'--package', '-p', '--exclude', '--features'}:
            if index + 1 >= len(args):
                raise RuntimeRefusal('unsupported_cargo_test_option')
            value = args[index + 1]
            if (not value or len(value) > 512 or value.startswith('-')
                    or re.fullmatch(r'[A-Za-z0-9_./?+ -]+', value) is None
                    or '..' in value.split('/') or '\\' in value):
                raise RuntimeRefusal('unsupported_cargo_test_option')
            options.extend([argument, value])
            index += 2
            continue
        if argument.startswith('--package=') or argument.startswith('--exclude=') or argument.startswith('--features='):
            flag, value = argument.split('=', 1)
            if (not value or len(value) > 512 or value.startswith('-')
                    or re.fullmatch(r'[A-Za-z0-9_./?+ -]+', value) is None
                    or '..' in value.split('/') or '\\' in value):
                raise RuntimeRefusal('unsupported_cargo_test_option')
            options.extend([flag, value])
            index += 2
            continue
        if argument == '--test' or argument.startswith('--test='):
            if argument == '--test':
                index += 1
                if index >= len(args):
                    raise RuntimeRefusal('unsupported_cargo_test_option')
                name = args[index]
            else:
                name = argument.split('=', 1)[1]
            if re.fullmatch(r'[A-Za-z0-9_-]+', name or '') is None:
                raise RuntimeRefusal('unsupported_cargo_test_option')
            selector = 'tests/' + name + '.rs'
            if selector not in selectors:
                selectors.append(selector)
            options.extend(['--test', name])
            index += 1
            continue
        if argument.startswith('-'):
            raise RuntimeRefusal('unsupported_cargo_test_option')
        if positional is not None:
            raise RuntimeRefusal('unsupported_cargo_test_option')
        if (len(argument) > 256 or re.fullmatch(r'[A-Za-z0-9_:.@+-]+', argument) is None
                or '..' in argument):
            raise RuntimeRefusal('unsupported_cargo_test_option')
        positional = argument
        index += 1
    if harness:
        allowed = {'--format=terse', '--test-threads=1', '-q', '--quiet'}
        index = 0
        while index < len(harness):
            value = harness[index]
            if value == '--format' and index + 1 < len(harness) and harness[index + 1] == 'terse':
                index += 2
                continue
            if value == '--test-threads' and index + 1 < len(harness) and harness[index + 1] == '1':
                index += 2
                continue
            if value not in allowed:
                raise RuntimeRefusal('unsupported_cargo_test_option')
            index += 1
    if positional is not None:
        options.append(positional)
    return options, selectors, harness


def cargo_test_selectors(argv):
    """Target selectors from a `cargo test` argv (canonical offline form included)."""
    if not isinstance(argv, list) or len(argv) < 2 or argv[:2] != ['cargo', 'test']:
        raise RuntimeRefusal('unsupported_profile_command')
    return list(_cargo_test_arguments(list(argv[2:]))[1])


def _cargo_source_has_tests(text):
    if isinstance(text, bytes):
        try:
            text = text.decode('utf-8')
        except UnicodeDecodeError:
            return False
    if not isinstance(text, str):
        return False
    return re.search(r'#\s*\[\s*(?:test\b|cfg\s*\(\s*test\s*\)\s*\])', text) is not None


def cargo_test_files(root, selectors):
    """Expand validated Cargo test selectors to repository test files."""
    root = Path(root)
    names = set()
    for selector in selectors or ['tests', 'src']:
        _cargo_test_selector(selector)
        if selector == 'tests':
            base = root / 'tests'
            if base.is_dir():
                for path in base.glob('*.rs'):
                    if path.is_file() and not path.is_symlink():
                        names.add(path.relative_to(root).as_posix())
                for path in base.glob('*/main.rs'):
                    if path.is_file() and not path.is_symlink():
                        names.add(path.relative_to(root).as_posix())
            continue
        if selector == 'src':
            base = root / 'src'
            candidates = base.rglob('*.rs') if base.is_dir() else ()
        else:
            target = root / selector
            if not target.is_file() or target.is_symlink():
                continue
            if selector.startswith('src/'):
                try:
                    body = target.read_bytes()
                except OSError:
                    continue
                if not _cargo_source_has_tests(body):
                    continue
            names.add(selector)
            continue
        for path in candidates:
            if not path.is_file() or path.is_symlink():
                continue
            try:
                body = path.read_bytes()
            except OSError:
                continue
            if _cargo_source_has_tests(body):
                names.add(path.relative_to(root).as_posix())
    return sorted(names)


def _cargo_structured_test_argv(cfg, candidate, report_path):
    if not isinstance(cfg, dict) or cfg.get('profile_id') != _CARGO_PROFILE_ID:
        raise RuntimeRefusal('unsupported_profile_command')
    argv = cfg.get('argv')
    if not isinstance(argv, list) or len(argv) < 2 or argv[:2] != ['cargo', 'test']:
        raise RuntimeRefusal('unsupported_profile_command')
    options, _selectors, _harness = _cargo_test_arguments(argv[2:])
    command = ['cargo', 'test', '--offline', '--locked', '--message-format=json',
               '--no-fail-fast'] + options
    command += ['--', '--format=terse', '--test-threads=1']
    return command, 'cargo-json'


def _cargo_test_outcomes(raw):
    if isinstance(raw, bytes):
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            return None
    elif isinstance(raw, str):
        text = raw
    else:
        return None
    build_success = False
    build_finished = False
    results = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith('{'):
            try:
                message = json.loads(line)
            except ValueError:
                return None
            if not isinstance(message, dict):
                return None
            if message.get('reason') == 'build-finished':
                if type(message.get('success')) is not bool:
                    return None
                build_finished = True
                build_success = message['success']
            continue
        match = _CARGO_TEST_RESULT_RE.match(line)
        if match is not None:
            status, passed, failed, ignored = match.groups()
            results.append((status, int(passed), int(failed), int(ignored)))
    if not build_finished or not build_success or not results:
        return None
    return results


def cargo_test_counts(raw):
    """Test-target and test counts from deterministic cargo test output."""
    results = _cargo_test_outcomes(raw)
    if results is None:
        return None
    return {
        'targets': len(results),
        'target_pass': sum(status == 'ok' for status, _p, _f, _i in results),
        'target_fail': sum(status == 'FAILED' for status, _p, _f, _i in results),
        'tests': sum(passed + failed + ignored for _s, passed, failed, ignored in results),
        'test_pass': sum(passed for _s, passed, _f, _i in results),
        'test_fail': sum(failed for _s, _p, failed, _i in results),
        'test_skip': sum(ignored for _s, _p, _f, ignored in results),
    }


def _cargo_structured_result(raw):
    results = _cargo_test_outcomes(raw)
    if results is None:
        return 'setup'
    if any(status == 'FAILED' or failed for status, _passed, failed, _ignored in results):
        return 'assertion'
    if any(passed for _status, passed, _failed, _ignored in results):
        return 'pass'
    return 'setup'


def _cargo_result_report(kind, raw, *, allow_missing=False):
    """Unwrap the trusted Cargo driver envelope; never infer evidence from logs."""
    if kind != 'cargo-json':
        raise RuntimeRefusal('structured_test_report_missing')
    try:
        payload = json.loads(raw)
        if (not isinstance(payload, dict)
                or set(payload) != {'returncode', 'stdout', 'stderr', 'report'}
                or type(payload['returncode']) is not int
                or not isinstance(payload['stdout'], str)
                or not isinstance(payload['stderr'], str)
                or not (payload['report'] is None or isinstance(payload['report'], str))):
            raise ValueError
    except (ValueError, TypeError, UnicodeError):
        raise RuntimeRefusal('structured_test_report_missing') from None
    if payload['report'] is None:
        if not allow_missing:
            raise RuntimeRefusal('structured_test_report_missing')
        return None, payload
    return payload['report'].encode(), payload


# Candidate-side driver for Graded plain `cargo test` commands. The verifier
# executes the same binary with --bridge; the candidate runs the actual test.
# It is compiled offline during install from stdlib-only Rust source.
CANDIDATE_CARGO_DRIVER_SOURCE = r'''use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

extern "C" { fn kill(pid: i32, sig: i32) -> i32; }

fn kill_group(pid: i32) {
    if pid > 0 { unsafe { kill(-pid, 9); } }
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn emit(returncode: i32, stderr: &str, report: Option<&str>) {
    let report_json = match report {
        Some(value) => format!("\"{}\"", json_escape(value)),
        None => "null".to_string(),
    };
    println!("{{\"returncode\":{},\"stdout\":\"\",\"stderr\":\"{}\",\"report\":{}}}",
             returncode, json_escape(stderr), report_json);
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (index, byte) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter().enumerate() { table[*byte as usize] = index as u8; }
    let bytes = value.as_bytes();
    if bytes.len() % 4 != 0 { return None; }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut index = 0;
    while index < bytes.len() {
        let a = table[bytes[index] as usize];
        let b = table[bytes[index + 1] as usize];
        if a == 255 || b == 255 { return None; }
        let pad2 = bytes[index + 2] == b'=';
        let pad3 = bytes[index + 3] == b'=';
        let c = if pad2 { 0 } else { table[bytes[index + 2] as usize] };
        let d = if pad3 { 0 } else { table[bytes[index + 3] as usize] };
        if c == 255 || d == 255 || (pad2 && !pad3) { return None; }
        out.push((a << 2) | (b >> 4));
        if !pad2 { out.push((b << 4) | (c >> 2)); }
        if !pad3 { out.push((c << 6) | d); }
        index += 4;
    }
    Some(out)
}

fn json_string_field(raw: &str, key: &str) -> Option<String> {
    let marker = format!("\"{}\"", key);
    let start = raw.find(&marker)? + marker.len();
    let rest = &raw[start..];
    let colon = rest.find(':')?;
    let mut chars = rest[colon + 1..].trim_start().chars();
    if chars.next()? != '"' { return None; }
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                _ => return None,
            },
            value => out.push(value),
        }
    }
    None
}

fn json_int_field(raw: &str, key: &str) -> Option<i32> {
    let marker = format!("\"{}\"", key);
    let start = raw.find(&marker)? + marker.len();
    let rest = &raw[start..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..].trim_start().chars()
        .take_while(|value| value.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn run_bridge(argv: &[String], timeout_s: i32) -> ! {
    let mut request = String::from("{\"argv\":[");
    for (index, value) in argv.iter().enumerate() {
        if index > 0 { request.push(','); }
        request.push('"');
        request.push_str(&json_escape(value));
        request.push('"');
    }
    request.push_str("],\"timeout_s\":");
    request.push_str(&timeout_s.to_string());
    request.push('}');
    let mut stream = match std::os::unix::net::UnixStream::connect("/ormas/bridge/socket") {
        Ok(value) => value,
        Err(error) => {
            eprintln!("ormas-cargo-candidate: {}", error);
            std::process::exit(2);
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs((timeout_s + 5) as u64)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs((timeout_s + 5) as u64)));
    if stream.write_all(request.as_bytes()).and_then(|_| stream.write_all(b"\n")).is_err() {
        std::process::exit(2);
    }
    let mut raw = Vec::new();
    let mut block = [0u8; 4096];
    loop {
        match stream.read(&mut block) {
            Ok(0) => break,
            Ok(count) => {
                raw.extend_from_slice(&block[..count]);
                if raw.len() > 1500000 { std::process::exit(2); }
                if raw.last() == Some(&b'\n') { break; }
            }
            Err(_) => std::process::exit(2),
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    if let Some(error) = json_string_field(&text, "error") {
        if !error.is_empty() {
            eprintln!("ormas-cargo-candidate: {}", error);
            std::process::exit(2);
        }
    }
    let returncode = match json_int_field(&text, "returncode") {
        Some(value) => value,
        None => std::process::exit(2),
    };
    let encoded = match json_string_field(&text, "output") {
        Some(value) => value,
        None => std::process::exit(2),
    };
    let output = match base64_decode(&encoded) {
        Some(value) => value,
        None => std::process::exit(2),
    };
    let _ = std::io::stdout().write_all(&output);
    if returncode == 0 { std::process::exit(0); }
    if returncode == 1 { std::process::exit(1); }
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 { std::process::exit(2); }
    let timeout_s: i32 = match args[1].parse() { Ok(value) if value > 0 => value, _ => std::process::exit(2) };
    let cap: usize = match args[2].parse() { Ok(value) if value > 0 => value, _ => std::process::exit(2) };
    let bridge = args.last().map(String::as_str) == Some("--bridge");
    let end = if bridge { args.len() - 1 } else { args.len() };
    let command: Vec<String> = args[3..end].to_vec();
    if command.is_empty() || command.iter().any(|value| value.is_empty()) {
        std::process::exit(2);
    }
    if bridge {
        let mut invocation = vec![args[0].clone(), args[1].clone(), args[2].clone()];
        invocation.extend(command.iter().cloned());
        run_bridge(&invocation, timeout_s);
    }
    let mut child = match Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn() {
            Ok(value) => value,
            Err(error) => {
                emit(127, &error.to_string(), Some(""));
                std::process::exit(2);
            }
        };
    let pid = child.id() as i32;
    let total = Arc::new(AtomicUsize::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout = Arc::new(Mutex::new(Vec::new()));
    let stderr = Arc::new(Mutex::new(Vec::new()));
    fn drain<R: Read + Send + 'static>(mut stream: R, target: Arc<Mutex<Vec<u8>>>,
            total: Arc<AtomicUsize>, exceeded: Arc<AtomicBool>, cap: usize, pid: i32) {
        let mut block = [0u8; 8192];
        loop {
            match stream.read(&mut block) {
                Ok(0) => break,
                Ok(count) => {
                    let previous = total.fetch_add(count, Ordering::SeqCst);
                    if previous + count > cap {
                        exceeded.store(true, Ordering::SeqCst);
                        kill_group(pid);
                        break;
                    }
                    if let Ok(mut output) = target.lock() {
                        output.extend_from_slice(&block[..count]);
                    }
                }
                Err(_) => break,
            }
        }
    }
    let mut readers = Vec::new();
    if let Some(stream) = child.stdout.take() {
        readers.push(thread::spawn({
            let total = total.clone(); let exceeded = exceeded.clone(); let target = stdout.clone();
            move || drain(stream, target, total, exceeded, cap, pid)
        }));
    }
    if let Some(stream) = child.stderr.take() {
        readers.push(thread::spawn({
            let total = total.clone(); let exceeded = exceeded.clone(); let target = stderr.clone();
            move || drain(stream, target, total, exceeded, cap, pid)
        }));
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let waiter = thread::spawn(move || {
        let status = child.wait();
        let _ = sender.send(status);
    });
    let mut timed_out = false;
    let status = match receiver.recv_timeout(Duration::from_secs(timeout_s as u64)) {
        Ok(value) => Some(value),
        Err(_) => {
            timed_out = true;
            kill_group(pid);
            receiver.recv().ok()
        }
    };
    let _ = waiter.join();
    for reader in readers { let _ = reader.join(); }
    let stdout = String::from_utf8_lossy(&stdout.lock().unwrap()).to_string();
    let mut stderr = String::from_utf8_lossy(&stderr.lock().unwrap()).to_string();
    let raw_code = match status {
        Some(Ok(value)) => value.code().unwrap_or(128),
        _ => 127,
    };
    let returncode = if timed_out { 124 } else if exceeded.load(Ordering::SeqCst) { 125 }
        else if raw_code == 0 { 0 } else { 1 };
    if raw_code == 127 && stderr.is_empty() { stderr = "cargo_spawn_failed".to_string(); }
    emit(returncode, &stderr, Some(&stdout));
    if returncode == 0 { std::process::exit(0); }
    if returncode == 1 { std::process::exit(1); }
    std::process::exit(2);
}
'''


if __name__ == "__main__":
    import base64
    try:
        configuration = json.loads(base64.b64decode(sys.argv[1]))
        raise SystemExit(run_verifier(configuration))
    except Exception as exc:
        reason = str(exc) if isinstance(exc, RuntimeRefusal) else "runtime_unavailable"
        sys.stderr.write("ormas-oci-verifier-v1: " + reason + "\n")
        raise SystemExit(124 if reason == "verification_timeout" else 98)
