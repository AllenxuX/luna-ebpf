#!/usr/bin/env python3
"""Run as root on a disposable Linux Docker host with iperf3 image, nsenter and tc."""
import json
import os
import pathlib
import re
import subprocess
import time
import urllib.request
import uuid

root = pathlib.Path(os.environ.get('RESULT_DIR', 'test-results/quality')).resolve()
image = os.environ.get('TEST_IMAGE', 'luna-ebpf-iperf-test:alpine3.21.3')
agent_image = os.environ.get('AGENT_IMAGE', 'luna-ebpf:0.3.0')
backend = os.environ.get('COLLECTOR_BACKEND', 'auto')
network = 'luna-quality-' + uuid.uuid4().hex[:10]
ids = {}
url = 'http://127.0.0.1:19815'
port = '15481'


def run(*args):
    return subprocess.check_output(args, text=True, timeout=60).strip()


def start(role, *args):
    ids[role] = run('docker', 'run', '-d', '--name', network + '-' + role, *args)


def inspect(role, field):
    return run('docker', 'inspect', '--format', field, ids[role])


def snapshot(stage):
    with urllib.request.urlopen(url + '/metrics', timeout=5) as response:
        text = response.read().decode()
    (root / (stage + '.metrics')).write_text(text)
    assert 'luna_exporter_up 1' in text
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r'(luna_(?:container|netns|exporter)_\w+)(?:\{(.*)\})? (\S+)', line)
        if match:
            labels = dict(re.findall(r'(\w+)="([^"]*)"', match[2] or ''))
            rows.append((match[1], labels, float(match[3])))
    return rows


def values(rows, metric, **required):
    return [v for name, labels, v in rows if name == metric and required.items() <= labels.items()]


def measure(rows, namespace):
    result = {}
    for field in ('connections', 'rtt_seconds', 'cwnd_segments', 'out_segs_total',
                  'retrans_events_total', 'retrans_segs_total', 'congestion_connections',
                  'state_connections', 'drops_total'):
        name = 'luna_container_tcp_' + field
        data = values(rows, name, container_id=ids['client'], peer_group='lab', service_port=port)
        result[field] = sum(data)
        assert not any(values(rows, name, container_id=ids['idle'])), ('idle cross attribution', name)
    retrans = values(rows, 'luna_netns_tcp_retrans_segs_total', netns=namespace)
    assert len(retrans) == 1, ('missing or duplicate client namespace', namespace, retrans)
    result['netns_retrans'] = retrans[0]
    return result


def exercise(namespace):
    address = inspect('server', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
    baseline = snapshot('baseline')
    for role in ('client', 'idle', 'server'):
        assert values(baseline, 'luna_container_tx_bytes_total', container_id=ids[role]), role
    initial = measure(baseline, namespace)
    assert initial['connections'] == 0
    args = ['docker', 'exec', ids['client'], 'iperf3', '-c', address, '-p', port,
            '-t', '20', '-P', '3', '-b', '12M', '-J']
    samples = []
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as process:
        for i in range(8):
            time.sleep(2)
            samples.append(measure(snapshot('active-%02d' % i), namespace))
        try:
            output, _ = process.communicate(timeout=45)
        except subprocess.TimeoutExpired:
            process.kill()
            raise
        (root / 'iperf.json').write_text(output)
        assert process.returncode == 0 and json.loads(output)['end']['sum_sent']['bytes'] > 0
    time.sleep(4)
    recovered = measure(snapshot('recovered'), namespace)
    result = dict(baseline=initial, samples=samples, recovered=recovered, ids=ids, netns=namespace)
    (root / 'results.json').write_text(json.dumps(result, indent=2))
    assert any(all(row[field] > 0 for field in ('connections', 'cwnd_segments',
               'state_connections', 'congestion_connections')) and row['rtt_seconds'] >= 0.005
               for row in samples), samples
    for field in ('out_segs_total', 'retrans_events_total', 'retrans_segs_total', 'netns_retrans'):
        assert max(row[field] for row in samples) > initial[field], field
    assert recovered['connections'] == 0 and recovered['congestion_connections'] == 0, recovered
    print('PASS TCP loss, delay, namespace, idle isolation and connection cleanup', flush=True)


def main():
    if not __debug__:
        raise RuntimeError('assertions must be enabled')
    root.mkdir(parents=True, exist_ok=True)
    config = root / 'quality.yaml'
    names = [network + '-' + role for role in ('client', 'idle', 'server')]
    config.write_text('tcp_quality: {enabled: true, interval: 1s, ports: [15481], '
                      'containers: ' + json.dumps(names) + ', '
                      'peer_groups: {lab: [0.0.0.0/0]}, netns: true, events: true, '
                      'state: true, drops: true}\n')
    run('docker', 'network', 'create', '--driver', 'bridge', '--internal', network)
    try:
        start('server', '--network', network, image, 'iperf3', '-s', '-p', port)
        start('client', '--network', network, image, 'sleep', '3600')
        # Same namespace, different socket owner. Expect a single netns series.
        start('idle', '--network', 'container:' + ids['client'], image, 'sleep', '3600')
        pid = int(inspect('client', '{{.State.Pid}}'))
        # Pin only the disposable client's netns. Never modify a host qdisc.
        fd = os.open('/proc/%d/ns/net' % pid, os.O_RDONLY)
        try:
            inode = os.fstat(fd).st_ino
            if (inode in (os.stat('/proc/self/ns/net').st_ino, os.stat('/proc/1/ns/net').st_ino)
                    or inspect('client', '{{.HostConfig.NetworkMode}}') != network
                    or int(inspect('client', '{{.State.Pid}}')) != pid):
                raise RuntimeError('private client namespace required')
            subprocess.run(['nsenter', '--net=/proc/self/fd/%d' % fd, 'tc', 'qdisc', 'add',
                            'dev', 'eth0', 'root', 'netem', 'delay', '20ms', 'loss', '3%', 'duplicate', '1%', 'reorder', '5%', '50%'],
                           pass_fds=(fd,), check=True)
        finally:
            os.close(fd)
        start('agent', '--network', 'host', '--privileged', '--pid', 'host', '--cgroupns', 'host',
              '-v', '/proc:/host/proc:ro', '-v', '/sys/fs/cgroup:/sys/fs/cgroup',
              '-v', '/var/run/docker.sock:/var/run/docker.sock:ro',
              '-v', str(config) + ':/quality.yaml:ro', agent_image, '--config', '/quality.yaml',
              '--proc-root', '/host/proc', '--listen-address', '127.0.0.1:19815',
              '--metrics-poll-interval', '1s', '--docker-reconcile-interval', '2s',
              '--collector-backend', backend)
        for _ in range(30):
            try:
                with urllib.request.urlopen(url + '/readyz', timeout=2):
                    break
            except OSError:
                time.sleep(1)
        else:
            raise RuntimeError('agent unavailable')
        time.sleep(4)
        exercise(str(inode))
    finally:
        if 'agent' in ids:
            log = subprocess.run(['docker', 'logs', ids['agent']], text=True, capture_output=True)
            (root / 'agent.log').write_text(log.stdout + log.stderr)
        for cid in reversed(list(ids.values())):
            subprocess.run(['docker', 'rm', '-f', cid])
        run('docker', 'network', 'rm', network)


if __name__ == '__main__':
    main()
