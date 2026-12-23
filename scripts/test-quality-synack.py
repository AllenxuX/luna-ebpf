#!/usr/bin/env python3
"""Suppress SYN-ACKs in a disposable server namespace only."""
import importlib.util
import os
import pathlib
import subprocess
import time

spec = importlib.util.spec_from_file_location("quality", pathlib.Path(__file__).with_name("test-quality.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
q.root.mkdir(parents=True, exist_ok=True)
conf = q.root / 'synack.yaml'
conf.write_text('tcp_quality: {enabled: true, events: true, interval: 1s, ports: [15481]}\n')
q.run('docker', 'network', 'create', '--internal', q.network)
try:
    q.start('server', '--network', q.network, q.image, 'iperf3', '-s', '-p', q.port)
    q.start('client', '--network', q.network, q.image, 'sleep', '3600')
    q.start('agent', '--privileged', '--network', 'host', '--pid', 'host', '--cgroupns', 'host',
            '-v', '/proc:/host/proc:ro', '-v', '/sys/fs/cgroup:/sys/fs/cgroup:ro',
            '-v', '/var/run/docker.sock:/var/run/docker.sock:ro', '-v', str(conf)+':/quality.yaml:ro',
            q.agent_image, '--config', '/quality.yaml', '--proc-root', '/host/proc',
            '--listen-address', '127.0.0.1:19815')
    time.sleep(3)
    q.snapshot('synack-before')
    address = q.inspect('server', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
    pid = q.inspect('server', '{{.State.Pid}}')
    fd = os.open('/proc/'+pid+'/ns/net', os.O_RDONLY)
    try:
        if (os.fstat(fd).st_ino in [os.stat(p).st_ino for p in ('/proc/1/ns/net','/proc/self/ns/net')]
                or q.inspect('server','{{.HostConfig.NetworkMode}}') != q.network
                or q.inspect('server','{{.State.Pid}}') != pid):
            raise RuntimeError('expected private server netns')
        def tc(*args):
            subprocess.run(['nsenter','--net=/proc/self/fd/%d'%fd,'tc',*args],pass_fds=(fd,),check=True)
        q.run('docker','exec',q.ids['client'],'iperf3','-c',address,'-p',q.port,'-t','1','-b','1M')
        tc('qdisc','add','dev','eth0','root','netem','loss','100%')
    finally:
        os.close(fd)
    q.run('docker','exec','-d',q.ids['client'],'iperf3','-c',address,'-p',q.port,'-t','1')
    time.sleep(6)
    rows = q.snapshot('synack-blocked')
    n = sum(q.values(rows,'luna_container_tcp_synack_retrans_events_total',container_id=q.ids['server']))
    print('server SYN-ACK retransmissions',n)
    assert n > 0
finally:
    for cid in reversed(list(q.ids.values())):
        subprocess.run(['docker','rm','-f',cid],stdout=subprocess.DEVNULL)
    q.run('docker','network','rm',q.network)
