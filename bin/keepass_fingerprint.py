"""Session-only KeePass unlock. No public address, keyring item or disk cache."""
import ctypes
import mmap
import os
import resource
import socket
import subprocess
import sys


MAX_SECRET = 65536
SERVICE = 'net.reactivated.Fprint'
DEVICE = SERVICE + '.Device'


def matched(status, done):
    return done is True and status == 'verify-match'


def verify():
    # A fresh system-bus connection per attempt prevents reusing queued results.
    # Its close also releases the claim if a device or daemon disappears.
    from gi.repository import Gio, GLib
    flags = Gio.DBusConnectionFlags
    bus = Gio.DBusConnection.new_for_address_sync(
        Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, None),
        flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION, None, None)
    bus.set_exit_on_close(False)
    loop = GLib.MainLoop()
    accepted = False
    timer = subscription = 0
    try:
        def call(dest, path, interface, method, args=None):
            return bus.call_sync(dest, path, interface, method, args, None,
                                 Gio.DBusCallFlags.NONE, 2000, None).unpack()

        path, = call(SERVICE, '/net/reactivated/Fprint/Manager', SERVICE + '.Manager',
                     'GetDefaultDevice')
        owner, = call('org.freedesktop.DBus', '/org/freedesktop/DBus',
                      'org.freedesktop.DBus', 'GetNameOwner', GLib.Variant('(s)', (SERVICE,)))
        call(owner, path, DEVICE, 'Claim', GLib.Variant('(s)', ('',)))

        def result(connection, sender, object_path, interface, member, params, user_data=None):
            nonlocal accepted
            if sender != owner or not params.is_of_type(GLib.VariantType.new('(sb)')):
                return
            status, done = params.unpack()
            if done:
                accepted = matched(status, done)
                loop.quit()

        def timeout():
            nonlocal timer
            timer = 0
            loop.quit()
            return GLib.SOURCE_REMOVE

        subscription = bus.signal_subscribe(owner, DEVICE, 'VerifyStatus', path, None,
                                             Gio.DBusSignalFlags.NONE, result)
        call(owner, path, DEVICE, 'VerifyStart', GLib.Variant('(s)', ('any',)))
        # Prompt only once the device has been claimed and the scan is active.
        subprocess.run(['/usr/bin/notify-send', '-t', '10000', 'KeePass Picker',
                        'Touch the reader to unlock. Password prompt in 10 seconds.'],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=2, check=True)
        timer = GLib.timeout_add(10000, timeout)
        loop.run()
        call(owner, path, DEVICE, 'VerifyStop')
        call(owner, path, DEVICE, 'Release')
        return accepted
    finally:
        if timer:
            GLib.source_remove(timer)
        if subscription:
            bus.signal_unsubscribe(subscription)
        bus.close_sync(None)


def serve(channel, authenticate):
    """Only the spawning agent holds the peer. Authenticate every release."""
    libc = ctypes.CDLL(None, use_errno=True)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if libc.prctl(4, 0, 0, 0, 0):  # PR_SET_DUMPABLE
        raise OSError('cannot disable dumps')
    with mmap.mmap(-1, MAX_SECRET, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as buf:
        buf.madvise(mmap.MADV_DONTDUMP)
        buf.madvise(mmap.MADV_DONTFORK)
        address = ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(buf)))
        if libc.mlock(address, MAX_SECRET):
            raise OSError('cannot lock password pages')
        try:
            channel.send(b'ready')
            size = channel.recv_into(buf)
            if not size:
                return
            channel.send(b'stored')
            while channel.recv(16) == b'verify':
                if authenticate():
                    with memoryview(buf)[:size] as secret:
                        channel.send(secret)
                else:
                    channel.send(b'')
        finally:
            ctypes.memset(address, 0, MAX_SECRET)


class Session:
    def __init__(self):
        self.channel = self.process = None

    def forget(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None
        if self.process is not None:
            try:
                self.process.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None

    def remember(self, password):
        self.forget()
        if not 0 < len(password) <= MAX_SECRET:
            return False
        try:
            self.channel, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
            with child:
                self.process = subprocess.Popen(
                    ['/usr/bin/python3', '-I', os.path.abspath(__file__)], stdin=child,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.channel.settimeout(3)
            if self.channel.recv(16) == b'ready':
                self.channel.send(password)
                if self.channel.recv(16) == b'stored':
                    self.size = len(password)
                    return True
        except OSError:
            pass
        self.forget()
        return False

    def retrieve(self):
        password = bytearray(self.size)
        try:
            self.channel.settimeout(18)
            self.channel.send(b'verify')
            size = self.channel.recv_into(password)
            if size == self.size:
                return password
        except OSError:
            pass
        self.forget()
        return None


if __name__ == '__main__':
    from gi.repository import Gio, GLib  # require bindings before accepting a secret
    with socket.socket(fileno=os.dup(sys.stdin.fileno())) as peer:
        serve(peer, verify)
