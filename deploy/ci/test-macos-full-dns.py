#!/usr/bin/env python3
"""DNS полного туннеля на настоящей macOS. Нужны права root и одноразовая машина.

Стенд создает utun и отвечает в нем за сервер DNS. Настройкой управляет процесс
`__macos-route-guard` собранного клиента, как и при обычном подключении.
"""
import json
import os
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

SERVERS = ['1.1.1.1', '8.8.8.8']
ANSWER = '10.53.53.53'
ANCHOR = 'com.apple/aivpn_dns'


def run(*args, check=True, timeout=20, **kwargs):
    done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and done.returncode:
        raise RuntimeError(f'{args}: {done.stdout} {done.stderr}')
    return done.stdout + done.stderr


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack(f'>{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


class Tunnel:
    """utun с сервером DNS на другом конце. В silent он принимает и молчит."""

    def __init__(self, address='10.99.0.2', peer='10.99.0.1', servers=SERVERS):
        self.device = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        self.device.connect('com.apple.net.utun_control')
        self.name = self.device.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b'\0').decode()
        self.silent = False
        self.queries = []
        run('ifconfig', self.name, address, peer, 'up')
        for server in servers:
            run('route', '-n', 'add', '-host', server, '-interface', self.name)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            packet = self.device.recv(4096)[4:]
            if packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_UDP:
                continue
            header = (packet[0] & 15) * 4
            source, port = struct.unpack('>HH', packet[header:header + 4])
            if port != 53:
                continue
            query = packet[header + 8:]
            end = query.index(b'\0', 12)
            labels, at = [], 12
            while at < end:
                labels.append(query[at + 1:at + 1 + query[at]].decode())
                at += 1 + query[at]
            self.queries.append(('.'.join(labels), socket.inet_ntoa(packet[16:20])))
            if self.silent:
                continue
            is_a = query[end + 1:end + 3] == b'\0\1'
            reply = (query[:2] + b'\x81\x80' + struct.pack('>4H', 1, is_a, 0, 0) + query[12:end + 5])
            if is_a:
                reply += b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 1, 4) + socket.inet_aton(ANSWER)
            body = struct.pack('>4H', 53, source, 8 + len(reply), 0) + reply
            head = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(body), 0, 0, 64, socket.IPPROTO_UDP, 0)
            head += packet[16:20] + packet[12:16]
            head = head[:10] + struct.pack('>H', checksum(head)) + head[12:]
            self.device.send(struct.pack('>I', socket.AF_INET) + head + body)

    def saw(self, name):
        return [server for query, server in self.queries if query.lower() == name.lower()]


class OtherVpn:
    """Другая VPN со своим общим сервером DNS, как Tailscale."""

    def __init__(self):
        self.tunnel = Tunnel('10.97.0.2', '10.97.0.1', ['10.97.0.53'])
        self.tunnel.silent = True
        self.scutil = subprocess.Popen(['scutil'], text=True, stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL)
        self.scutil.stdin.write('d.init\nd.add ServerAddresses * 10.97.0.53\n'
                                'd.add SupplementalMatchDomains * ""\n'
                                'd.add SupplementalMatchOrders * # 101400\n'
                                'add State:/Network/Service/other-vpn/DNS temporary\n')
        self.scutil.stdin.flush()
        time.sleep(1)

    def close(self):
        self.scutil.stdin.close()
        self.scutil.wait(timeout=5)


class Guard:
    def __init__(self, client):
        self.process = subprocess.Popen([client, '__macos-route-guard'], text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.reply()

    def reply(self):
        line = self.process.stdout.readline().strip()
        assert line == 'ok', line

    def dns(self, interface, servers):
        self.process.stdin.write(json.dumps({'interface': interface, 'servers': servers}) + '\n')
        self.process.stdin.flush()
        self.reply()

    def crash_client(self):
        """Гибель клиента закрывает канал, дальше процесс работает сам."""
        self.process.stdin.close()
        assert self.process.wait(timeout=15) == 0


def resolve(name, timeout=15):
    """Путь обычной программы: getaddrinfo через mDNSResponder."""
    code = f'import socket; print(socket.getaddrinfo({name!r}, 443, socket.AF_INET)[0][4][0])'
    try:
        return run(sys.executable, '-c', code, check=False, timeout=timeout).strip().splitlines()[-1]
    except subprocess.TimeoutExpired:
        return 'timeout'


def fresh():
    return f'probe-{secrets.token_hex(4)}.example.com'


def physical_resolver():
    config = run('scutil', '--dns').partition('DNS configuration (for scoped queries)')[0]
    for server in re.findall(r'nameserver\[\d+\] : ([\d.]+)', config):
        if server not in SERVERS:
            return server
    raise RuntimeError(config)


def answers(server):
    out = run('dig', '+time=2', '+tries=1', '+short', f'@{server}', 'example.com', 'A', check=False)
    return bool(re.search(r'^\d+\.\d+\.\d+\.\d+$', out, re.M))


def registered():
    return 'aivpn-' in run('scutil', input='list State:/Network/Service/.*/DNS\nquit\n')


def blocked_rules():
    return run('pfctl', '-a', ANCHOR, '-s', 'rules', check=False).count('port = 53')


def step(text):
    print(text, flush=True)


def check(client):
    assert os.geteuid() == 0, 'Нужны права root'
    physical = physical_resolver()
    step(f'DNS физической сети: {physical}')
    assert answers(physical) and re.match(r'\d', resolve('example.com')), 'Нет DNS до проверки'
    tunnel = Tunnel()
    name = fresh()
    resolve(name)
    assert not tunnel.saw(name), tunnel.queries
    step('Без настройки система спрашивает DNS физической сети')

    guard = Guard(client)
    try:
        guard.dns(tunnel.name, SERVERS)
        step(run('scutil', '--dns').partition('DNS configuration (for scoped queries)')[0])
        name = fresh()
        assert resolve(name) == ANSWER, tunnel.queries
        assert tunnel.saw(name)
        step(f'Имя узнано через туннель у {tunnel.saw(name)[0]}')
        assert not answers(physical), 'DNS физической сети доступен мимо туннеля'
        step('Прямой запрос к DNS физической сети заблокирован')
        other = OtherVpn()
        name, started = fresh(), time.monotonic()
        assert resolve(name) == ANSWER, run('scutil', '--dns')
        elapsed = time.monotonic() - started
        assert elapsed < 2 and not other.tunnel.saw(name), (elapsed, other.tunnel.queries)
        other.close()
        step(f'DNS другой VPN не мешает, имя узнано за {elapsed:.2f} с')
        tunnel.silent = True
        silent = resolve('www.iana.org')
        assert not re.match(r'\d+\.', silent), f'Ответ пришел мимо туннеля: {silent}'
        assert tunnel.saw('www.iana.org')
        tunnel.silent = False
        step(f'При молчании DNS туннеля запрос не уходит к провайдеру: {silent}')
        guard.crash_client()
    except BaseException:
        guard.process.kill()
        raise
    assert not registered() and not blocked_rules()
    assert answers(physical) and re.match(r'\d', resolve('www.wikipedia.org'))
    step('После гибели клиента прежний DNS снова работает')

    guard = Guard(client)
    guard.dns(tunnel.name, SERVERS)
    assert registered() and blocked_rules() == 6, run('pfctl', '-a', ANCHOR, '-s', 'rules', check=False)
    guard.process.send_signal(signal.SIGKILL)
    guard.process.wait(timeout=5)
    time.sleep(2)
    assert not registered(), 'Запись DNS пережила свой процесс'
    assert not blocked_rules() and answers(physical), 'Запрет DNS пережил свой процесс'
    step('После SIGKILL всех процессов прежний DNS снова работает')

    run('pfctl', '-a', ANCHOR, '-f', '-', input='block return out quick proto udp to any port 53\n')
    assert blocked_rules()
    guard = Guard(client)
    assert not blocked_rules()
    guard.dns(tunnel.name, SERVERS)
    guard.dns(tunnel.name, [])
    assert not registered() and not blocked_rules() and answers(physical)
    guard.crash_client()
    step('Следы прошлого запуска убраны, отключение возвращает прежний DNS')


if __name__ == '__main__':
    check(os.path.realpath(sys.argv[1]))
