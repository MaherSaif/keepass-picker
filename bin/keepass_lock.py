"""Fail-closed Hyprland lock state via hyprland_lock_notify_v1.

Protocol: https://wayland.app/protocols/hyprland-lock-notify-v1
Only a private Wayland connection is used; no input or locker is invoked.
"""

import os
import select
import socket
import struct
import time


class LockMonitor:
    def __init__(self):
        self.sock = None
        self.locked = True
        self.buffer = b""
        self.manager = None
        self.ready = False
        self.generation = 0
        try:
            display = os.environ.get("WAYLAND_DISPLAY", "wayland-0")
            if not os.path.isabs(display):
                runtime = os.environ.get("XDG_RUNTIME_DIR")
                if not runtime:
                    return
                display = os.path.join(runtime, display)
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(0.5)
            self.sock.connect(display)
            # wl_display.get_registry(new_id=2), then a roundtrip callback 3.
            self._send(1, 1, struct.pack("=I", 2))
            self._send(1, 0, struct.pack("=I", 3))
            self._roundtrip(3)
            if self.manager is None:
                raise ValueError("Hyprland lock notification unavailable")
            interface = b"hyprland_lock_notifier_v1\0"
            payload = (struct.pack("=II", self.manager, len(interface))
                       + interface + b"\0" * (-len(interface) % 4)
                       + struct.pack("=II", 1, 4))
            self._send(2, 0, payload)       # wl_registry.bind
            self._send(4, 1, struct.pack("=I", 5))  # get_lock_notification
            self._send(1, 0, struct.pack("=I", 6))
            # Protocol sends locked immediately if already locked. No initial
            # unlocked event exists, so only this completed barrier proves it.
            self.locked = False
            self._roundtrip(6)
            self.ready = True
            self.sock.setblocking(False)
        except (OSError, ValueError, struct.error):
            self.close()

    def _send(self, obj, opcode, payload):
        self.sock.sendall(struct.pack("=II", obj, ((8 + len(payload)) << 16) | opcode)
                          + payload)

    def _roundtrip(self, callback):
        deadline = time.monotonic() + 0.5
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.sock], [], [], remaining)[0]:
                raise ValueError("Wayland roundtrip timed out")
            if callback in self._receive():
                return

    def _receive(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ValueError("Wayland disconnected")
        self.buffer += chunk
        callbacks = set()
        while len(self.buffer) >= 8:
            obj, word = struct.unpack_from("=II", self.buffer)
            size, opcode = word >> 16, word & 0xffff
            if size < 8 or size % 4:
                raise ValueError("invalid Wayland frame")
            if len(self.buffer) < size:
                break
            payload = self.buffer[8:size]
            self.buffer = self.buffer[size:]
            if obj == 1 and opcode == 0:
                raise ValueError("Wayland protocol error")
            if obj == 2 and opcode == 0:
                name, length = struct.unpack_from("=II", payload)
                if payload[8:8 + length] == b"hyprland_lock_notifier_v1\0":
                    self.manager = name
            elif obj == 2 and opcode == 1:
                if struct.unpack("=I", payload)[0] == self.manager:
                    raise ValueError("lock notifier removed")
            elif obj == 5:
                if opcode not in (0, 1):
                    raise ValueError("invalid lock event")
                self.locked = opcode == 0
                if self.locked:
                    self.generation += 1
            elif obj in (3, 6) and opcode == 0:
                callbacks.add(obj)
        return callbacks

    def poll(self):
        if not self.ready:
            return True
        try:
            # Bound draining so an event flood cannot monopolize a watchdog.
            for _ in range(16):
                if not select.select([self.sock], [], [], 0)[0]:
                    return self.locked
                self._receive()
            raise ValueError("Wayland event flood")
        except (OSError, ValueError, struct.error):
            self.close()
            return True

    def close(self):
        self.ready = False
        self.locked = True
        if self.sock is not None:
            self.sock.close()
            self.sock = None
