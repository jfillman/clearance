"""For clearance#694 only: what a caller of the gateway, and a plain TCP connect, see while the adapter's pods go away and
come back. Prints one line per event with its UTC time. Usage: probe.py SECONDS LABEL [HOST ...]"""

import datetime
import socket
import sys
import threading
import time

import client

seconds, label, hosts = float(sys.argv[1]), sys.argv[2], sys.argv[3:]
session, end, lock = client.session_id(), time.monotonic() + seconds, threading.Lock()


def say(kind, began, took, what):
    with lock:
        print(f"{label} {began.strftime('%H:%M:%S.%f')[:-3]} {kind} {took * 1000:.0f} ms {what}", flush=True)


def loop(kind, one, wait):
    while time.monotonic() < end:
        began, at = datetime.datetime.now(datetime.UTC), time.monotonic()
        try:
            what = one()
        except Exception as e:
            what = repr(e)
        say(kind, began, time.monotonic() - at, what)
        time.sleep(wait)


def through():
    status, h, body = client.call("catalog.read", session)
    return f"{status} record {h.get('clearance-record')}" if status == 200 else f"{status} {body}"


def connect(host):
    def one():
        socket.create_connection((host, 9191), timeout=4).close()
        return "connected"
    return one


threads = [threading.Thread(target=loop, args=("call", through, 0.4))]
threads += [threading.Thread(target=loop, args=(f"connect {h}", connect(h), 0.4)) for h in hosts]
for t in threads:
    t.start()
for t in threads:
    t.join()
