#!/usr/bin/env python3
"""Run only on a Linux Docker test host. All qdiscs live in a pinned private netns."""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import time

spec = importlib.util.spec_from_file_location("quality", pathlib.Path(__file__).with_name("test-quality.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
q.root.mkdir(parents=True, exist_ok=True)
binary = q.root / 'send'
conf = q.root / 'peers.yaml'
subprocess.run(['go','build','-o',str(binary),'scripts/test-peer-sender.go'],
               env=dict(os.environ, CGO_ENABLED='0'),check=True)
conf.write_text(json.dumps({'tcp_quality':dict(enabled=True,interval='1s',ports=[9092],
    containers=[q.network+'-sender'],peer_ip=True,max_peers=3,peer_ttl='6s',
    events=True,state=True,drops=True)}))
clients = []
handles = {}
roles = ('normal','loss','slow')
addr = {}
results = []
reader = """
import socket,sys,time,pathlib
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,16384 if sys.argv[2]=='slow' else 1048576)
s.settimeout(40)
s.connect((sys.argv[1],9092))
s.sendall(b'x')
while True:
    if sys.argv[2]=='slow' and pathlib.Path(sys.argv[3]).exists():
        time.sleep(0.05)
    elif not s.recv(65536):
        break
"""
pause = q.root / 'pause'
pause.unlink(missing_ok=True)

def private(role):
    pid = q.inspect(role,'{{.State.Pid}}')
    fd = os.open('/proc/'+pid+'/ns/net',os.O_RDONLY)
    handles[role]=fd
    if (os.fstat(fd).st_ino in (os.stat('/proc/1/ns/net').st_ino,os.stat('/proc/self/ns/net').st_ino)
            or q.inspect(role,'{{.HostConfig.NetworkMode}}')!=q.network
            or q.inspect(role,'{{.State.Pid}}')!=pid):
        raise RuntimeError('private test namespace required')
    addr[role]=q.inspect(role,'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')

def ns(role,*args,background=False):
    fd=handles[role]
    cmd=['nsenter','--net=/proc/self/fd/%d'%fd,*args]
    if background:
        return subprocess.Popen(cmd,pass_fds=(fd,))
    return subprocess.check_output(cmd,pass_fds=(fd,),text=True)

def tc(*args):
    return ns('sender','tc',*args)

def snap(stage):
    rows=q.snapshot(stage)
    assert all(c.poll() is None for c in clients)
    result={}
    for role in roles:
        def val(field,**labels):
            return sum(q.values(rows,'luna_container_tcp_peer_'+field,peer_ip=addr[role],
                       container_id=q.ids['sender'],service_port='9092',**labels))
        result[role]={k:val(k) for k in ('connections','retrans_events_total','timeout_retrans_events_total',
           'retrans_segs_total','out_segs_total','zero_window_connections','zero_window_blocked_connections',
           'zero_window_transitions_total','rwnd_limited_seconds_total','notsent_bytes','send_window_bytes')}
        result[role]['qdisc']=val('drops_total',reason='SKB_DROP_REASON_QDISC_DROP')
    (q.root/(stage+'.ss')).write_text(ns('sender','ss','-tin','sport = :9092'))
    results.append(dict(stage=stage,peers=result))
    (q.root/'results.json').write_text(json.dumps(dict(ips=addr,samples=results),indent=2))
    return result

q.run('docker','network','create','--internal',q.network)
try:
    q.start('sender','--network',q.network,'-v',str(binary)+':/send:ro',q.image,'/send')
    private('sender')
    for role in roles:
        q.start(role,'--network',q.network,q.image,'sleep','3600')
        private(role)
    q.start('agent','--privileged','--network','host','--pid','host','--cgroupns','host',
            '-v','/proc:/host/proc:ro','-v','/sys/fs/cgroup:/sys/fs/cgroup:ro',
            '-v','/var/run/docker.sock:/var/run/docker.sock:ro','-v',str(conf)+':/cfg:ro',
            q.agent_image,'--config','/cfg','--proc-root','/host/proc','--listen-address','127.0.0.1:19815',
            '--collector-backend',q.backend)
    tc('qdisc','add','dev','eth0','root','handle','1:','prio','bands','3','priomap',*(['0']*16))
    tc('qdisc','add','dev','eth0','parent','1:3','handle','30:','netem','loss','0%')
    tc('filter','add','dev','eth0','parent','1:','protocol','ip','prio','1','flower','dst_ip',addr['loss'],'classid','1:3')
    time.sleep(2)
    for role in roles:
        clients.append(ns(role,sys.executable,'-c',reader,addr['sender'],role,str(pause),background=True))
    time.sleep(3)
    before=snap('baseline')
    assert all(x['connections']==1 for x in before.values()),before
    pause.touch()
    def loss(p):
        tc('qdisc','change','dev','eth0','parent','1:3','handle','30:','netem','loss',p)
    loss('100%')
    time.sleep(4)
    snap('blackout')
    loss('4%')
    time.sleep(6)
    impaired=snap('impaired')
    loss('0%')
    time.sleep(2)
    hold=snap('hold')
    pause.unlink()
    time.sleep(5)
    after=snap('recovered')
    stats=json.loads(tc('-s','-j','qdisc','show','dev','eth0'))
    (q.root/'tc.json').write_text(json.dumps(stats,indent=2))
    count=next(d['drops'] for d in stats if d['kind']=='netem')
    print(addr, 'tc drops',count,'peers',after,flush=True)
    assert after['normal']['retrans_events_total']==0
    for role in roles:
        assert after[role]['connections']==1
        assert after[role]['timeout_retrans_events_total']<=after[role]['retrans_events_total']
    assert count>0 and after['loss']['qdisc']==count
    assert after['loss']['retrans_events_total']>before['loss']['retrans_events_total']
    assert after['loss']['timeout_retrans_events_total']>0
    assert after['loss']['retrans_segs_total']>0
    for role in ('normal','slow'):
        assert after[role]['qdisc']==0 and after[role]['timeout_retrans_events_total']==0
    for role in ('normal','loss'):
        assert hold[role]['zero_window_connections']==0
    assert impaired['slow']['zero_window_blocked_connections']==1 and hold['slow']['zero_window_connections']==1
    assert after['slow']['zero_window_connections']==0 and after['slow']['zero_window_transitions_total']>=1
    assert after['slow']['rwnd_limited_seconds_total']>before['slow']['rwnd_limited_seconds_total']+5
    for c in clients:
        c.terminate()
        c.wait(timeout=4)
    time.sleep(10)
    rows=q.snapshot('expired')
    assert q.values(rows,'luna_exporter_tcp_peer_groups')==[0]
    assert not any(name.startswith('luna_container_tcp_peer_') for name,_,_ in rows)
    assert q.values(rows,'luna_exporter_tcp_collector_up',collector='timeout')==[1]
    for metric in ('errors_total','lost_events_total','peer_limited_total'):
        assert q.values(rows,'luna_exporter_tcp_'+metric)==[0]
    print('PASS peer isolation, drops, RTO, zero-window, recovery and TTL')
finally:
    for c in clients:
        if c.poll() is None:
            c.kill()
            c.wait()
    for fd in handles.values():
        os.close(fd)
    if 'agent' in q.ids:
        log=subprocess.run(['docker','logs',q.ids['agent']],capture_output=True,text=True)
        (q.root/'agent.log').write_text(log.stdout+log.stderr)
    for cid in reversed(list(q.ids.values())):
        subprocess.run(['docker','rm','-f',cid],stdout=subprocess.DEVNULL)
    q.run('docker','network','rm',q.network)
    binary.unlink(missing_ok=True)
