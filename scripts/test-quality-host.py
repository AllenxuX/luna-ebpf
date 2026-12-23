#!/usr/bin/env python3
"""Host-mode TCP isolation, IPv6, peer groups, congestion algorithms and Reset."""
import importlib.util
import json
import pathlib
import socket
import struct
import subprocess
import time
import os

spec = importlib.util.spec_from_file_location("quality", pathlib.Path(__file__).with_name("test-quality.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
q.root.mkdir(parents=True,exist_ok=True)
conf = q.root / 'host.yaml'
roles = ['client','server','idle']
conf.write_text(json.dumps({'tcp_quality':dict(enabled=True,interval='1s',ports=[15482,15483,15484],
    containers=[q.network+'-'+r for r in roles],peer_groups={'ipv4':['127.0.0.0/8'],'ipv6':['::1/128']},
    events=True,state=True,drops=True)}))
procs=[]
try:
    for r in roles:
        q.start(r,'--network','host',q.image,'sleep','3600')
    for p in (15482,15483):
        q.run('docker','exec','-d',q.ids['server'],'iperf3','-s','-B','127.0.0.1' if p==15482 else '::1','-p',str(p))
    q.start('agent','--privileged','--network','host','--pid','host','--cgroupns','host',
            '-v','/proc:/host/proc:ro','-v','/sys/fs/cgroup:/sys/fs/cgroup:ro',
            '-v','/var/run/docker.sock:/var/run/docker.sock:ro','-v',str(conf)+':/quality.yaml:ro',
            q.agent_image,'--config','/quality.yaml','--proc-root','/host/proc','--listen-address','127.0.0.1:19815',
            '--metrics-poll-interval','1s','--docker-reconcile-interval','2s','--collector-backend',q.backend)
    time.sleep(3)
    q.snapshot('host-before')
    for addr,port,algo in [('127.0.0.1',15482,'cubic'),('::1',15483,'bbr')]:
        procs.append(subprocess.Popen(['docker','exec',q.ids['client'],'iperf3','-c',addr,'-p',str(port),'-t','12','-b','2M','-C',algo,'-J'],stdout=subprocess.PIPE,text=True))
    time.sleep(5)
    rows=q.snapshot('host-active')
    for peer,port,algo in [('ipv4','15482','cubic'),('ipv6','15483','bbr')]:
        match=dict(container_id=q.ids['client'],peer_group=peer,service_port=port)
        assert sum(q.values(rows,'luna_container_tcp_congestion_connections',algorithm=algo,**match))>=1,match
        assert sum(q.values(rows,'luna_container_tcp_connections',**match))>=1
        assert sum(q.values(rows,'luna_container_tcp_out_segs_total',**match))>0
    assert not any(q.values(rows,'luna_container_tcp_connections',container_id=q.ids['idle']))
    ns=str(os.stat('/proc/self/ns/net').st_ino)
    assert len(q.values(rows,'luna_netns_tcp_retrans_segs_total',netns=ns))==1
    for p in procs:
        output,_=p.communicate(timeout=20)
        assert p.returncode==0 and json.loads(output)['end']['sum_sent']['bytes']>0
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',15484))
        listener.listen()
        listener.settimeout(6)
        reset=subprocess.Popen(['docker','exec',q.ids['client'],'iperf3','-c','127.0.0.1','-p','15484','-t','1'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with listener.accept()[0] as conn:
            time.sleep(2)
            conn.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
        reset.wait(timeout=8)
    time.sleep(3)
    rows=q.snapshot('host-after')
    assert sum(q.values(rows,'luna_container_tcp_received_resets_total',container_id=q.ids['client'],service_port='15484'))>0
    assert not any(q.values(rows,'luna_container_tcp_connections',container_id=q.ids['client']))
    print('PASS host shared namespace, CUBIC, BBR, IPv4/IPv6 peer groups, idle isolation, Reset and close')
finally:
    if 'agent' in q.ids:
        log=subprocess.run(['docker','logs',q.ids['agent']],capture_output=True,text=True)
        (q.root/'host-agent.log').write_text(log.stdout+log.stderr)
    for cid in reversed(list(q.ids.values())):
        subprocess.run(['docker','rm','-f',cid],stdout=subprocess.DEVNULL)
    for p in procs:
        if p.poll() is None:p.kill()
