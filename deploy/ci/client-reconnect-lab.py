"""Внутренняя часть test-client-reconnect.sh. Запускается в отдельной сети."""
import errno
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def wait_until(predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    raise AssertionError(description)


def upload():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for index in range(60):
            sender.sendto(index.to_bytes(2, 'big') + bytes(768), ('10.0.0.1', 9001))
            time.sleep(0.8)


def check_route_cleanup(bin_dir, inside, env, handshakes, output, processes, ping=None):
    # Оба маршрута получают тот же физический интерфейс. Только один из них
    # должен исчезнуть вместе с маршрутом к VPN-серверу после SIGKILL.
    command(*inside, 'ip', 'route', 'add', 'default', 'via', '192.0.2.1', 'dev', 'client0')
    command(*inside, 'ip', 'route', 'add', '198.51.100.0/25', 'via', '192.0.2.1',
            'dev', 'client0', 'proto', '99')
    command(*inside, 'ip', 'route', 'add', '203.0.113.0/24', 'via', '192.0.2.1',
            'dev', 'client0', 'proto', '99')
    baseline = handshakes()
    client = subprocess.Popen([*inside, str(bin_dir / 'aivpn-client'),
                               '--tun-name', 'clivpn', '--full-tunnel',
                               '--exclude-routes', '198.51.100.0/24,203.0.113.0/24'],
                              env=env, stdout=output, stderr=subprocess.STDOUT)
    processes.append(client)

    def route(prefix):
        return json.loads(command(*inside, 'ip', '-j', 'route', 'show', 'exact', prefix,
                                  capture_output=True).stdout)

    bypass = '192.0.2.1/32'
    excluded = '198.51.100.0/24'
    foreign = {prefix: route(prefix) for prefix in ('198.51.100.0/25', '203.0.113.0/24', 'default')}
    assert all(foreign.values()), 'Контрольный маршрут отсутствует'
    wait_until(lambda: route(bypass) and route(excluded) and handshakes() > baseline
               and (ping is None or ping()), 30, 'Нет активного VPN с маршрутами через LAN')
    baseline = handshakes()
    command(*inside, 'ip', 'addr', 'del', '192.0.2.2/24', 'dev', 'client0')
    command(*inside, 'ip', 'addr', 'add', '192.0.2.3/24', 'dev', 'client0')
    for prefix in ('default', '198.51.100.0/25', '203.0.113.0/24'):
        command(*inside, 'ip', 'route', 'replace', prefix, 'via', '192.0.2.1', 'dev', 'client0',
                *([] if prefix == 'default' else ['proto', '99']))
    wait_until(lambda: handshakes() > baseline and route(bypass) and route(excluded)
               and (ping is None or ping()), 30, 'Не восстановилась сессия со сменившимся адресом LAN')
    print('Смена адреса LAN: новый handshake и обходы восстановлены', flush=True)
    client.kill()
    assert client.wait(timeout=5) < 0
    def clean():
        ipv6 = command(*inside, 'ip', '-6', 'route', 'show', 'proto', '244',
                       capture_output=True).stdout
        return not any((route(bypass), route(excluded), route('0.0.0.0/1'), ipv6))
    try:
        wait_until(clean, 10, 'Маршруты пережили аварийное завершение клиента')
    except AssertionError:
        for family in ('-4', '-6'):
            print(command(*inside, 'ip', family, 'route', 'show', capture_output=True,
                          text=True).stdout, end='', flush=True)
        raise
    assert all(route(prefix) == snapshot for prefix, snapshot in foreign.items())
    print('SIGKILL: обход сервера и split сняты, чужой маршрут и default сохранены', flush=True)


LAN_DNS = {'v4': '192.0.2.1', 'v6': 'fd00:192::1'}
LAN_ANSWER, VPN_ANSWER = '192.0.2.53', '10.53.53.53'
# Сервер системы за маршрутизатором и посторонний сервер, известный только программе.
ROUTED_DNS, OTHER_DNS, OTHER_ANSWER = '198.51.100.53', '203.0.113.53', '10.54.54.54'
# В VPN стенда нет IPv6, без перенаправления туннель отбрасывает такие запросы.
ROUTED_DNS6 = '2001:db8:53::53'


def dns_answer(query, address):
    """Ответ A с заданным адресом на запрос с одним вопросом."""
    question = query[12:query.index(b'\0', 12) + 5]
    return (query[:2] + b'\x81\x80' + struct.pack('>4H', 1, 1, 0, 0) + question
            + b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 1, 4) + socket.inet_aton(address))


def dns_server(address, answer, seen):
    """Сервер DNS стенда. Без answer он принимает запросы и молчит."""
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    udp = socket.socket(family, socket.SOCK_DGRAM)
    tcp = socket.socket(family, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for listener in (udp, tcp):
        listener.bind((address, 53))
    tcp.listen()

    def datagrams():
        while True:
            query, peer = udp.recvfrom(2048)
            seen.append(peer[0])
            if answer:
                udp.sendto(dns_answer(query, answer), peer)

    def streams():
        while True:
            stream, peer = tcp.accept()
            with stream:
                size = struct.unpack('>H', stream.recv(2))[0]
                query = stream.recv(size)
                seen.append(peer[0])
                if answer:
                    reply = dns_answer(query, answer)
                    stream.sendall(struct.pack('>H', len(reply)) + reply)

    for loop in (datagrams, streams):
        threading.Thread(target=loop, daemon=True).start()


def dns_query(server, protocol):
    """Запускается внутри пространства клиента и печатает адрес из ответа."""
    family = socket.AF_INET6 if ':' in server else socket.AF_INET
    query = (os.urandom(2) + b'\x01\x00' + struct.pack('>4H', 1, 0, 0, 0)
             + b'\x05probe\x04test\0' + struct.pack('>HH', 1, 1))
    with socket.socket(family, socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect((server, 53))
        if protocol == 'udp':
            sock.send(query)
            reply = sock.recv(2048)
        else:
            sock.sendall(struct.pack('>H', len(query)) + query)
            size = struct.unpack('>H', sock.recv(2))[0]
            reply = sock.recv(size)
    assert reply[:2] == query[:2]
    print(socket.inet_ntoa(reply[-4:]))


def check_full_tunnel_dns(bin_dir, inside, env, output, processes):
    lan, vpn, silent = [], [], []
    command('ip', 'addr', 'add', LAN_DNS['v6'] + '/64', 'dev', 'server0', 'nodad')
    command(*inside, 'ip', 'addr', 'add', 'fd00:192::2/64', 'dev', 'client0', 'nodad')
    for address in ('1.1.1.1', '8.8.8.8', ROUTED_DNS, OTHER_DNS):
        command('ip', 'addr', 'add', address + '/32', 'dev', 'lo')
    command('ip', 'addr', 'add', ROUTED_DNS6 + '/128', 'dev', 'lo', 'nodad')
    command(*inside, 'ip', '-6', 'route', 'add', 'default', 'via', LAN_DNS['v6'], 'dev', 'client0')
    Path('/etc/resolv.conf').write_text(f'nameserver {ROUTED_DNS}\nnameserver {ROUTED_DNS6}\n')
    dns_server(ROUTED_DNS6, LAN_ANSWER, lan)
    dns_server(ROUTED_DNS, LAN_ANSWER, lan)
    dns_server(OTHER_DNS, OTHER_ANSWER, [])
    for address in LAN_DNS.values():
        dns_server(address, LAN_ANSWER, lan)
    # Первый сервер по умолчанию молчит, как при блокировке DNS на VPN-сервере.
    dns_server('1.1.1.1', None, silent)
    dns_server('8.8.8.8', VPN_ANSWER, vpn)
    command(*inside, 'ip', 'route', 'add', 'default', 'via', '192.0.2.1', 'dev', 'client0')

    def ask(server, protocol):
        result = subprocess.run([*inside, sys.executable, __file__, 'dns-query',
                                 server, protocol], capture_output=True, text=True)
        return result.stdout.strip() or result.stderr.strip().rpartition('\n')[2]

    paths = [(server, protocol) for server in (*LAN_DNS.values(), ROUTED_DNS)
             for protocol in ('udp', 'tcp')]

    def expect(answer, description):
        lan.clear()
        tunnel = [(ROUTED_DNS6, 'udp'), (ROUTED_DNS6, 'tcp')] if answer == VPN_ANSWER else []
        got = {path: ask(*path) for path in paths + tunnel}
        assert set(got.values()) == {answer}, (description, got)
        assert (not lan) == (answer == VPN_ANSWER), (description, lan)
        assert ask(OTHER_DNS, 'udp') == OTHER_ANSWER, description
        print(description, flush=True)

    def connect(*options):
        offset = Path('client.log').stat().st_size
        client = subprocess.Popen([*inside, str(bin_dir / 'aivpn-client'), '--tun-name', 'clivpn',
                                   '--full-tunnel', *options],
                                  env=env, stdout=output, stderr=subprocess.STDOUT)
        processes.append(client)

        def log():
            return Path('client.log').read_bytes()[offset:].decode(errors='replace')
        wait_until(lambda: 'AIVPN-STATUS connected' in log(), 30, 'Нет полного туннеля')
        return client, log

    def tables():
        return command(*inside, 'nft', 'list', 'tables', capture_output=True, text=True).stdout

    def stop(client, sig):
        client.send_signal(sig)
        client.wait(timeout=10)
        wait_until(lambda: 'aivpn_dns' not in tables(), 10, 'Правила DNS пережили клиент')

    expect(LAN_ANSWER, 'До подключения отвечает DNS провайдера')
    assert ask(ROUTED_DNS6, 'udp') == LAN_ANSWER
    client, _ = connect('--tunnel-dns', 'system')
    expect(LAN_ANSWER, 'Без защиты DNS идет мимо полного туннеля')
    stop(client, signal.SIGTERM)

    client, log = connect()
    assert 'DNS goes through the VPN: 1.1.1.1, 8.8.8.8, 10.0.0.1' in log(), log()
    expect(VPN_ANSWER, 'Полный туннель: DNS провайдера не получает запросов, отвечает запасной сервер VPN')
    assert silent and all(peer.startswith('10.0.0.') for peer in vpn + silent), (vpn, silent)
    # То же делает `killall -9 aivpn-client`. Помощник остается и убирает правила.
    named = [int(path.name) for path in Path('/proc').iterdir() if path.name.isdigit()
             and (path / 'comm').read_text().strip() == 'aivpn-client']
    assert client.pid in named, named
    for pid in named:
        os.kill(pid, signal.SIGKILL)
    stop(client, signal.SIGKILL)
    expect(LAN_ANSWER, 'SIGKILL по имени клиента: прежний DNS снова работает')
    assert ask(ROUTED_DNS6, 'udp') == LAN_ANSWER

    client, _ = connect('--kill-switch', '--tunnel-dns', '8.8.8.8')
    expect(VPN_ANSWER, 'Kill switch пропускает DNS через VPN')
    helpers = [int(path.name) for path in Path('/proc').iterdir() if path.name.isdigit()
               and b'__network-helper' in (path / 'cmdline').read_bytes()]
    assert len(helpers) == 1, helpers
    os.kill(helpers[0], signal.SIGKILL)
    client.kill()
    client.wait(timeout=10)
    assert 'aivpn_dns' in tables(), 'Стенд не воспроизвел оставшиеся правила'
    client, _ = connect('--tunnel-dns', '8.8.8.8')
    command(*inside, 'nft', 'delete', 'table', 'inet', 'aivpn_ks')
    expect(VPN_ANSWER, 'Правила после SIGKILL помощника заменены новым подключением')
    stop(client, signal.SIGTERM)
    expect(LAN_ANSWER, 'После отключения прежний DNS снова работает')


def check_access(processes, ping, handshakes, server, common):
    def request(method, path, body=None, expected=200):
        conn = http.client.HTTPConnection('localhost', timeout=5)
        try:
            conn.sock = socket.socket(socket.AF_UNIX)
            conn.sock.settimeout(5)
            conn.sock.connect('/run/management.sock')
            conn.request(method, '/api/v1/' + path,
                         None if body is None else json.dumps(body),
                         {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == expected, (method, path, response.status)
            response.read()
        finally:
            conn.close()

    service, client = processes
    client_id = json.loads(Path('clients.json').read_text())['clients'][0]['id']
    path = 'clients/' + client_id
    before = handshakes()
    request('PATCH', path, {'enabled': False})
    wait_until(lambda: 'client temporarily disabled' in Path('client.log').read_text(),
               15, 'Нет уведомления о временной блокировке')
    assert client.poll() is None and not ping()
    request('PATCH', path, {'enabled': True})
    time.sleep(2)
    assert handshakes() == before and client.poll() is None
    wait_until(lambda: handshakes() > before and ping(), 55, 'Доступ не восстановился')
    print('Временное отключение и восстановление без перезапуска клиента', flush=True)
    offset = Path('client.log').stat().st_size
    request('POST', path + '/revoke', expected=204)
    assert client.wait(timeout=10) == 0
    log = Path('client.log').read_bytes()[offset:]
    assert b'AIVPN-STATUS rejected revoked' in log and b'AIVPN-STATUS reconnecting' not in log
    assert not ping()
    print('Отзыв остановил повторы и передачу данных', flush=True)

    config = Path('server.json')
    original = config.read_bytes()
    request('POST', 'config/apply', {'exit_node': '192.0.2.9:51820'})
    trial = config.read_bytes()
    assert trial != original
    command(server, '--list-clients', *common, capture_output=True)
    assert config.read_bytes() == trial
    service.kill()
    assert service.wait(timeout=5) < 0
    command(server, '--list-clients', *common, capture_output=True)
    assert config.read_bytes() == original and not Path('server.json.aivpn-trial').exists()
    print('SIGKILL сервера во время пробы. Подтвержденный файл восстановлен', flush=True)


def check(bin_dir, masks, routes_only=False, dns=False, access=False, full_dns=False):
    links = json.loads(command('ip', '-j', 'link', capture_output=True).stdout)
    if [link['ifname'] for link in links] != ['lo'] or not Path('/etc/aivpn').is_dir():
        raise RuntimeError('Требуется одноразовый стенд test-client-reconnect.sh')
    command('ip', 'link', 'set', 'lo', 'up')
    command('ip', 'netns', 'add', 'client')
    command('ip', 'link', 'add', 'server0', 'type', 'veth', 'peer', 'name', 'client0')
    command('ip', 'link', 'set', 'client0', 'netns', 'client')
    command('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'server0')
    command('ip', 'link', 'set', 'server0', 'up')
    inside = ['ip', 'netns', 'exec', 'client']
    command(*inside, 'ip', 'link', 'set', 'lo', 'up')
    command(*inside, 'ip', 'addr', 'add', '192.0.2.2/24', 'dev', 'client0')
    command(*inside, 'ip', 'link', 'set', 'client0', 'up')

    # Даем ядру завершить настройку IPv6 на новом veth до запуска клиента.
    wait_until(lambda: not command(*inside, 'ip', '-6', '-o', 'addr', 'show', 'tentative',
                                   capture_output=True).stdout, 10, 'IPv6 DAD не завершен')

    server = str(bin_dir / 'aivpn-server')
    key = Path('test.key')
    key.write_bytes(os.urandom(32))
    common = ['--key-file', str(key), '--clients-db', './clients.json']
    if access or full_dns:
        Path('server.json').write_text('{}')
        common += ['--config', 'server.json']
    elif routes_only:
        Path('server.json').write_text('{"enable_nat": false}')
        common += ['--config', 'server.json']
    elif dns:
        Path('server.json').write_text(json.dumps({
            'dns': {'upstream_doh': 'https://127.0.0.1:9999/dns-query'}
        }))
        common += ['--config', 'server.json']
    enroll = command(server, '--add-client', 'stand', '--server-ip', '192.0.2.1:19443',
                     *common, capture_output=True)
    profile = re.search(rb'aivpn://[^\s\x1b]+', enroll.stdout + enroll.stderr)
    if not profile:
        raise RuntimeError('Тестовый профиль не получен')
    env = dict(os.environ, AIVPN_CONNECTION_KEY=profile[0].decode(), RUST_LOG='info')
    for name in ('AIVPN_DISABLE_NETCHANGE', 'AIVPN_TRANSPORT'):
        env.pop(name, None)
    management = []
    if access:
        management = ['--management-socket', '/run/management.sock']
        command(server, '--set-client-qos', 'stand', '--priority', '1', *common, capture_output=True)
    processes = []
    with open('server.log', 'w') as server_log, open('client.log', 'w') as client_log:
        try:
            processes.append(subprocess.Popen([server, '--listen', '192.0.2.1:19443',
                             '--tun-name', 'srvvpn', '--mask-dir', str(masks), *management, *common],
                             stdout=server_log, stderr=subprocess.STDOUT))
            def handshakes():
                return Path('server.log').read_text().count('PFS ratchet complete for')

            if routes_only:
                check_route_cleanup(bin_dir, inside, env, handshakes, client_log, processes)
                return

            if full_dns:
                check_full_tunnel_dns(bin_dir, inside, env, client_log, processes)
                return

            processes.append(subprocess.Popen([*inside, str(bin_dir / 'aivpn-client'),
                             '--tun-name', 'clivpn', '--preferred-mask', 'webrtc_yandex_telemost_v1'],
                             env=env, stdout=client_log, stderr=subprocess.STDOUT))

            def ping():
                return subprocess.run([*inside, 'ping', '-I', 'clivpn', '-c1', '-W1', '10.0.0.1'],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

            wait_until(lambda: handshakes() >= 1 and ping(), 35, 'Нет начальной связи через VPN')
            if access:
                check_access(processes, ping, handshakes, server, common)
                return
            if dns:
                # В этом пространстве имен нет других DNS-служб.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    try:
                        probe.bind(('10.0.0.1', 53))
                    except OSError as error:
                        if error.errno != errno.EADDRINUSE:
                            raise
                    else:
                        raise AssertionError('После запуска туннеля DNS-прокси не слушает порт 53')
                print('DNS-прокси слушает VPN-адрес', flush=True)
            baseline = handshakes()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind(('10.0.0.1', 9001))
                receiver.settimeout(5)
                sender = subprocess.Popen([*inside, sys.executable, __file__, 'upload'])
                processes.append(sender)
                for index in range(60):
                    data, _ = receiver.recvfrom(2048)
                    assert data == index.to_bytes(2, 'big') + bytes(768), 'Потеря или перестановка данных'
                assert sender.wait(timeout=5) == 0
            assert handshakes() == baseline and ping(), 'Односторонний поток вызвал переподключение'
            print('60/60 датаграмм без ответов, сессия сохранена', flush=True)
            command(*inside, 'ip', 'link', 'add', 'unused0', 'type', 'veth', 'peer', 'name', 'unused1')
            command(*inside, 'ip', 'link', 'set', 'unused0', 'up')
            for _ in range(10):
                assert ping() and handshakes() == baseline, 'Посторонний интерфейс прервал VPN'
                time.sleep(0.7)
            print('Посторонний интерфейс не прервал передачу', flush=True)
            log_offset = Path('client.log').stat().st_size
            command('tc', 'qdisc', 'add', 'dev', 'server0', 'root', 'netem', 'loss', '100%')
            command(*inside, 'tc', 'qdisc', 'add', 'dev', 'client0', 'root', 'netem', 'loss', '100%')
            assert not ping(), 'Стенд не отключил передачу'
            wait_until(lambda: b'AIVPN-STATUS reconnecting' in Path('client.log').read_bytes()[log_offset:],
                       90, 'Клиент не обнаружил полный обрыв')
            command('tc', 'qdisc', 'del', 'dev', 'server0', 'root')
            command(*inside, 'tc', 'qdisc', 'del', 'dev', 'client0', 'root')
            wait_until(lambda: handshakes() > baseline and ping(), 75, 'После обрыва не восстановился трафик')
            print('После полного обрыва новый PFS и двусторонний трафик без перезапуска процесса')
            processes[1].terminate()
            assert processes[1].wait(timeout=10) == 0
            check_route_cleanup(bin_dir, inside, env, handshakes, client_log, processes, ping)
            processes[0].terminate()
            assert processes[0].wait(timeout=10) == 0, 'Сервер не завершился штатно'
            stats = json.loads(Path('clients.json').read_text())['clients'][0]['stats']
            assert stats['total_connections'] > 0 and stats['bytes_in'] > 0 and stats['bytes_out'] > 0, (
                'После SIGTERM не сохранены счетчики короткой сессии'
            )
            print('При остановке сервера сохранены счетчики подключений и трафика')
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            for name in ['server.log', 'client.log']:
                for line in Path(name).read_text().splitlines():
                    if any(mark in line for mark in ['TX without data RX', 'Native network-change',
                                                     'PFS ratchet complete for', 'Client run failed',
                                                     'ERROR', 'Недопустимый адрес', 'Сетевой помощник',
                                                     'DNS stays with the system']):
                        print(line)


if __name__ == '__main__':
    if sys.argv[1:] == ['upload']:
        upload()
    elif sys.argv[1:2] == ['dns-query']:
        dns_query(*sys.argv[2:])
    else:
        check(Path(sys.argv[1]), Path(sys.argv[2]), routes_only=sys.argv[3:] == ['--routes-only'],
              dns=sys.argv[3:] == ['--dns'], access=sys.argv[3:] == ['--access'],
              full_dns=sys.argv[3:] == ['--full-dns'])
