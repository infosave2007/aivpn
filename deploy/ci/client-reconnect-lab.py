"""Внутренняя часть test-client-reconnect.sh. Запускается в отдельной сети."""
import errno
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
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


def check(bin_dir, masks, routes_only=False, dns=False, access=False):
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
    if access:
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
                                                     'ERROR', 'Недопустимый адрес', 'Сетевой помощник']):
                        print(line)


if __name__ == '__main__':
    if sys.argv[1:] == ['upload']:
        upload()
    else:
        check(Path(sys.argv[1]), Path(sys.argv[2]), routes_only=sys.argv[3:] == ['--routes-only'],
              dns=sys.argv[3:] == ['--dns'], access=sys.argv[3:] == ['--access'])
