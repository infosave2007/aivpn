"""Внутренняя часть test-client-reconnect.sh. Запускается в отдельной сети."""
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


def check(bin_dir, masks):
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
    enroll = command(server, '--add-client', 'stand', '--server-ip', '192.0.2.1:19443',
                     *common, capture_output=True)
    profile = re.search(rb'aivpn://[^\s\x1b]+', enroll.stdout + enroll.stderr)
    if not profile:
        raise RuntimeError('Тестовый профиль не получен')
    env = dict(os.environ, AIVPN_CONNECTION_KEY=profile[0].decode(), RUST_LOG='info')
    for name in ('AIVPN_DISABLE_NETCHANGE', 'AIVPN_TRANSPORT'):
        env.pop(name, None)
    processes = []
    with open('server.log', 'w') as server_log, open('client.log', 'w') as client_log:
        try:
            processes.append(subprocess.Popen([server, '--listen', '192.0.2.1:19443',
                             '--tun-name', 'srvvpn', '--mask-dir', str(masks), *common],
                             stdout=server_log, stderr=subprocess.STDOUT))
            processes.append(subprocess.Popen([*inside, str(bin_dir / 'aivpn-client'),
                             '--tun-name', 'clivpn', '--preferred-mask', 'webrtc_yandex_telemost_v1'],
                             env=env, stdout=client_log, stderr=subprocess.STDOUT))

            def handshakes():
                return Path('server.log').read_text().count('PFS ratchet complete for')

            def ping():
                return subprocess.run([*inside, 'ping', '-I', 'clivpn', '-c1', '-W1', '10.0.0.1'],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

            wait_until(lambda: handshakes() >= 1 and ping(), 35, 'Нет начальной связи через VPN')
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
            command(*inside, 'ip', 'link', 'add', 'unused0', 'type', 'dummy')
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
                                                     'PFS ratchet complete for', 'Client run failed']):
                        print(line)


if __name__ == '__main__':
    if sys.argv[1:] == ['upload']:
        upload()
    else:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
