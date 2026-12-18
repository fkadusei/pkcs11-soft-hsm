#!/usr/bin/env python3
"""Local Kubernetes lifecycle and observability; never deletes key storage."""
import argparse
import datetime as dt
import fcntl
import getpass
import stat
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import types
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import operations
import host_recovery
import retained_backup

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(os.environ.get('HSM_LAB_STATE_DIR',str(ROOT/'.lab')))
BIN = Path(os.environ.get('HSM_LAB_BIN_DIR',str(ROOT/'bin')))
if not STATE.is_absolute() or not BIN.is_absolute():raise RuntimeError('state and binary overrides must be absolute')
CONTROL = STATE / 'controller.json'
FORWARD = STATE / 'forward.json'
RETAINED = STATE / 'retained-store.json'
RETAINED_PROFILE = host_recovery.private(RETAINED) if RETAINED.exists() else None
if RETAINED_PROFILE:
    if os.environ.get('KUBECONFIG') and os.environ['KUBECONFIG'] != RETAINED_PROFILE['kubeconfig']:
        raise RuntimeError('Kubeconfig differs from the retained HSM store profile.')
    os.environ['KUBECONFIG'] = RETAINED_PROFILE['kubeconfig']
NAMESPACE = os.environ.get('HSM_LAB_NAMESPACE', RETAINED_PROFILE['namespace'] if RETAINED_PROFILE else 'hsm-lab')
if not re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',NAMESPACE):raise RuntimeError('invalid lifecycle namespace')
DEPLOYMENT = 'hsm-lab'

def retained_guard(ctx):
    if not RETAINED_PROFILE:return
    if ctx != RETAINED_PROFILE['context'] or NAMESPACE != RETAINED_PROFILE['namespace']:
        raise LabError('Saved context or namespace differs from the retained HSM store.')
    try:host_recovery.check_host(RETAINED_PROFILE,restored=True)
    except (OSError,ValueError,KeyError,host_recovery.RecoveryError) as e:
        raise LabError('Retained HSM store guard refused startup: '+str(e)) from None

def planned_backup(ctx):
    if not RETAINED_PROFILE or ctx != RETAINED_PROFILE['context']:
        return False
    marker = STATE / 'retained-backup-running.json'
    try:
        value = host_recovery.private(marker)
        age = time.time() - value['started_at']
        if (value.get('version') != 1 or value.get('context') != ctx or
            value.get('pvc_uid') != RETAINED_PROFILE['pvc_uid'] or
            type(value.get('pid')) is not int or not 0 <= age <= 240):
            return False
        os.kill(value['pid'], 0)
        return True
    except (OSError,ValueError,KeyError,TypeError):
        return False

def operations_host():return types.SimpleNamespace(**globals())

class LabError(Exception):
    pass

class LocalAccessDenied(LabError, PermissionError):
    pass

def run(args, timeout=15):
    try:
        p = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError:
        return 127, '', f'{args[0]} is not installed'
    except subprocess.TimeoutExpired:
        return 124, '', f'{args[0]} timed out after {timeout}s'

def docker_ready():
    endpoint = os.environ.get('DOCKER_HOST', '')
    if endpoint.startswith('unix://'):
        path = endpoint[len('unix://'):]
        if not path.startswith('/'):
            return False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(3)
                connection.connect(path)
                connection.sendall(b'GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n')
                return b' 200 ' in connection.recv(128).split(b'\r\n', 1)[0]
        except OSError:
            return False
    return run(['docker', 'info', '--format', '{{.OSType}}'], 15)[0] == 0

def read_json(path):
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}

def write_json(path, value):
    STATE.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=STATE, delete=False) as f:
        os.chmod(f.name, 0o600)
        json.dump(value, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
        temp = f.name
    os.replace(temp, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def context(requested=None):
    selected = requested or os.environ.get('HSM_KUBE_CONTEXT')
    if not selected:
        try:
            selected = (STATE / 'kube-context').read_text().strip()
        except FileNotFoundError:
            rc, selected, err = run(['kubectl', 'config', 'current-context'])
            if rc:
                raise LabError(err)
    if not selected or '\n' in selected:
        raise LabError('Select a Kubernetes context with --context or HSM_KUBE_CONTEXT.')
    return selected

def kube(ctx, *args):
    return ['kubectl', '--context', ctx, '--request-timeout=10s', *args]

def ns(ctx, *args):
    return kube(ctx, '-n', NAMESPACE, *args)

def owned(record):
    pid = record.get('pid')
    marker = record.get('owner')
    if not isinstance(pid, int) or pid <= 1 or not isinstance(marker, str) or not marker:
        return False
    rc, args, _ = run(['ps', '-p', str(pid), '-o', 'args='], 3)
    return rc == 0 and str(Path(__file__).resolve()) in args and '_supervise' in args and marker in args

def local_port(record, requested):
    candidate = requested if requested is not None else record.get('port', 8084)
    return candidate if isinstance(candidate, int) and 1024 <= candidate <= 65535 else 8084

def health(port):
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=2) as r:
            body = json.load(r)
            return r.status == 200 and body.get('engine') in ('SoftHSM 2.7.0', 'SoftHSM 2.7.0+pqc.9ad87341') and body.get('status') == 'ready'
    except (OSError, ValueError, urllib.error.URLError):
        return False

def port_busy(port):
    with socket.socket() as s:
        return s.connect_ex(('127.0.0.1', port)) == 0

def credential_file(ctx):
    explicit = os.environ.get('HSM_CREDENTIAL_FILE')
    if explicit:
        return Path(explicit)
    profile = STATE / 'management-profile.json'
    try:
        fd = os.open(profile, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        raise LabError('Cannot read the saved management profile; bootstrap fallback is disabled.') from None
    try:
        with os.fdopen(fd, 'r') as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise LabError('Management profile must be a private regular file (chmod 600).')
            raw = f.read(8193)
        if len(raw) > 8192:
            raise ValueError()
        value = json.loads(raw)
        path = value.get('credential_file')
        if value.get('version') != 1 or value.get('context') != ctx or value.get('namespace') != NAMESPACE:
            raise LabError('Management profile belongs to a different context/namespace or version; configure this lab explicitly.')
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError()
        return Path(path)
    except (OSError, ValueError, UnicodeError, AttributeError):
        raise LabError('Invalid management profile; bootstrap fallback is disabled. Reconfigure the credential explicitly.') from None

def configure_management(args):
    if not args.credential_file:
        raise LabError('configure requires --credential-file PRIVATE_FILE.')
    ctx = context(args.context)
    path = Path(args.credential_file).expanduser().absolute()
    record = read_json(CONTROL)
    if not owned(record) or record.get('context') != ctx:
        raise LabError('Run make start for the selected context before configuring management access.')
    meta = host_management(ctx, 'credentials', port=args.port, credential=path)
    profile = {'version': 1, 'context': ctx, 'namespace': NAMESPACE,
               'credential_file': str(path), 'identity': meta['name'], 'expires_at': meta['expires_at']}
    write_json(STATE / 'management-profile.json', profile)
    print(f'Management profile saved for {meta["name"]} ({meta["role"]}) at {STATE / "management-profile.json"}.')
    print('Status, audit, probe, monitoring and diagnosis will use this credential across terminal sessions and reboots. No credential value is stored in the profile.')
    return 0

def host_management(ctx, path, payload=None, port=None, credential=None):
    credential = credential or credential_file(ctx)
    if credential is None:
        raise LabError('Configure an individual management credential first.')
    try:
        fd = os.open(credential, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'r') as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise LabError('Management credential must be a private regular file (chmod 600).')
            secret = f.read(8193).strip()
        if len(secret) != 64:
            raise LabError('Invalid management credential file.')
        record = read_json(CONTROL)
        if record.get('context') and record['context'] != ctx:
            raise LabError('Website supervisor context differs from the selected cluster.')
        port = local_port(record, port)
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request(f'http://127.0.0.1:{port}/api/v1/{path}',
            data=payload.encode() if payload is not None else None,
            headers={'Authorization': 'Bearer ' + secret, 'Content-Type': 'application/json'})
        with opener.open(request, timeout=90 if path == 'probe' else 15) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        raise LabError(f'Management request rejected (HTTP {e.code}); check credential expiry or recovery.') from None
    except urllib.error.URLError as e:
        if isinstance(e.reason, PermissionError):
            raise LocalAccessDenied('Sandbox denied the local reminder API connection; request approval for the exact reminder command.') from None
        raise LabError('Local API is unavailable; check lab and credential access.') from None
    except (OSError, UnicodeError):
        raise LabError('Private credential or local API is unavailable; run make start and check the file path.') from None

def application(ctx, port=None):
    try:
        if credential_file(ctx):
            return host_management(ctx, 'status', port=port), None
    except LabError as e:
        return None, str(e)
    rc, output, error = run(ns(ctx, 'exec', f'deployment/{DEPLOYMENT}', '-c', 'hsm', '--', 'hsmctl', '--token-file', '/data/bootstrap-admin.key', 'status'), 15)
    if rc:
        return None, error or output
    try:
        return json.loads(output), None
    except ValueError:
        return None, 'Application status returned invalid JSON.'

def snapshot(ctx, port, detail=True):
    record = read_json(CONTROL)
    result = {'context': ctx, 'namespace': NAMESPACE, 'url': f'http://localhost:{port}/',
              'supervisor_owned': owned(record), 'supervisor_context': record.get('context'),
              'website_reachable': health(port), 'docker_ready': False, 'cluster_ready': False,
              'deployment_ready': False, 'storage_bound': False, 'state': 'unavailable', 'issues': []}
    result['docker_ready'] = docker_ready()
    if not result['docker_ready']:
        result['issues'].append('Docker is unavailable. Start Docker Desktop (macOS) or your Docker engine.')
    rc, _, error = run(kube(ctx, 'get', '--raw=/readyz'), 12)
    result['cluster_ready'] = rc == 0
    if rc:
        result['issues'].append(f'Kubernetes context {ctx} is unavailable: {error}')
        return result
    rc, out, error = run(ns(ctx, 'get', 'deployment', DEPLOYMENT, '-o', 'json'), 12)
    if rc:
        result['issues'].append('HSM deployment is missing. Run make images and make deploy for first installation.')
        return result
    deployment = json.loads(out)
    desired = deployment['spec'].get('replicas', 1)
    available = deployment.get('status', {}).get('availableReplicas', 0)
    result.update(desired_replicas=desired, available_replicas=available)
    result['deployment_ready'] = desired == 1 and available >= 1
    rc, out, _ = run(ns(ctx, 'get', 'pvc', 'hsm-data', '-o', 'json'), 12)
    if rc == 0:
        pvc = json.loads(out)
        result['storage_bound'] = pvc.get('status', {}).get('phase') == 'Bound'
        result['storage_uid'] = pvc['metadata']['uid']
        result['storage_volume'] = pvc['spec'].get('volumeName')
        if not result['storage_bound']:
            result['issues'].append('HSM persistent storage is not Bound; inspect the claim and storage provider.')
    else:
        result['issues'].append('HSM persistent-volume claim is missing; do not recreate key storage as a diagnostic action.')
    if not desired:
        result['state'] = 'stopped'
        result['issues'].append('Workload is scaled to zero. Run make start.')
    elif not result['deployment_ready']:
        result['issues'].append('Workload is not ready. Run make diagnose and inspect logs/events.')
    elif not result['website_reachable']:
        result['state'] = 'website-offline'
        result['issues'].append('Workload is healthy but the local website connection is absent. Run make start.')
    else:
        result['state'] = 'ready'
    if detail and available:
        app, error = application(ctx, port)
        result['application'] = app
        if error:
            result['issues'].append('Application status unavailable: ' + error)
            if result['state'] == 'ready':
                result['state'] = 'degraded'
        elif app.get('maintenance') or not app.get('gateway_ready') or app.get('faults', {}).get('unavailable') or app.get('faults', {}).get('audit_unavailable'):
            result['state'] = 'degraded'
            result['issues'].append('Maintenance or an application failure exercise is active; controls were not reset automatically.')
    try:
        profile,digest,_=operations.selected_profile(types.SimpleNamespace(profile=None),operations_host(),ctx)
        if profile:
            dependency=read_json(STATE/'dependency-state.json')
            checked=dt.datetime.fromisoformat(dependency.get('checked_at',''))
            age=(dt.datetime.now(dt.timezone.utc)-checked).total_seconds()
            verified=owned(record) and dependency.get('owner')==record.get('owner') and dependency.get('profile_sha256')==digest and dependency.get('ready') is True and 0<=age<=30
            result['dependencies']={'ready':bool(verified),'code':dependency.get('code','not_observed')}
            if not verified and result['state']=='ready':result['state']='degraded';result['issues'].append('Configured witness/collector supervision is not freshly ready; inspect preflight and dependency logs.')
        elif (result.get('application') or {}).get('audit_profile')=='witnessed-audit-v1':
            result['state']='degraded';result['issues'].append('Witnessed mode needs an explicit dependency supervision profile.')
    except (operations.OperationsError,OSError,ValueError,TypeError):
        if result['state']=='ready':result['state']='degraded'
        result['issues'].append('Dependency profile/state is unreadable or stale; no fallback was selected.')
    if result['state'] == 'ready' and not result['storage_bound']:
        result['state'] = 'degraded'
    if result['state'] == 'ready' and not result['docker_ready']:
        result['state'] = 'degraded'
    if record and result['supervisor_owned'] and record.get('context') != ctx:
        result['issues'].append('A managed website supervisor targets a different context; use that saved context to stop it first.')
        result['state'] = 'context-mismatch'
    if RETAINED_PROFILE:
        try:
            retained_guard(ctx)
            result['retained_store_guard'] = True
        except LabError as error:
            result['retained_store_guard'] = False
            result['issues'].append(str(error))
            result['state'] = 'unavailable'
        try:
            backup = retained_backup.check(STATE, 36)
            result['backup'] = {'recent': backup['recent'], 'age_hours': backup['age_hours'], 'max_age_hours': 36}
            if not backup['recent']:
                result['issues'].append('Encrypted platform backup is older than 36 hours.')
                if result['state'] == 'ready':result['state'] = 'degraded'
        except (OSError,ValueError,KeyError,host_recovery.RecoveryError) as error:
            result['backup'] = {'recent': False, 'error': 'unavailable_or_mismatched'}
            result['issues'].append('Current encrypted platform backup is unavailable or differs from the retained store.')
            if result['state'] == 'ready':result['state'] = 'degraded'
    return result

def lock():
    STATE.mkdir(mode=0o700, exist_ok=True)
    f = open(STATE / 'lifecycle.lock', 'a')
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        raise LabError('Another lifecycle command is running; wait for it to finish.')
    return f

def wait_cluster(ctx, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if run(kube(ctx, 'get', '--raw=/readyz'), 12)[0] == 0:
            return
        time.sleep(2)
    raise LabError(f'Kubernetes {ctx} did not become ready. Run make diagnose; no cluster was recreated.')

def ensure_cluster(ctx):
    if not docker_ready():
        raise LabError('Start Docker Desktop (macOS) or your Docker engine, then rerun make start. Key storage has not been changed.')
    if ctx.startswith('kind-'):
        name = ctx.removeprefix('kind-')
        rc, nodes, error = run(['docker', 'ps', '-a', '--filter', 'label=io.x-k8s.kind.cluster=' + name, '--format', '{{.Names}}'])
        if rc or not nodes:
            raise LabError(f'Existing kind cluster {name} was not found. Diagnose the original cluster/storage; start will not recreate it.')
        rc, stopped, error = run(['docker', 'ps', '-a', '--filter', 'label=io.x-k8s.kind.cluster=' + name, '--filter', 'status=exited', '--format', '{{.Names}}'])
        if rc:
            raise LabError(error)
        if stopped:
            rc, _, error = run(['docker', 'start', *stopped.splitlines()], 60)
            if rc:
                raise LabError(error)
    elif ctx != 'docker-desktop':
        raise LabError('Automatic startup supports saved local kind-* and docker-desktop contexts only.')
    wait_cluster(ctx, 120)

def stop_owned(record):
    if not owned(record):
        return False
    os.kill(record['pid'], signal.SIGTERM)
    end = time.monotonic() + (60 if record.get('profile_sha256') else 10)
    while time.monotonic() < end and owned(record):
        time.sleep(.1)
    if owned(record):
        raise LabError('Website supervisor did not stop; inspect its log. No unrelated process was killed.')
    return True

def start(args):
    with lock():
        ctx = context(args.context)
        record = read_json(CONTROL)
        port = local_port(record, args.port)
        if owned(record) and (record.get('context') != ctx or record.get('port') != port):
            raise LabError('A supervisor is running with another context/port. Stop that instance before changing targets.')
        if not owned(record) and port_busy(port):raise LabError('Port is occupied by an unmanaged listener; startup refused before workload changes.')
        ensure_cluster(ctx)
        retained_guard(ctx)
        profile,digest,profile_path=operations.selected_profile(args,operations_host(),ctx)
        preliminary=operations.preflight(operations_host(),ctx,port,profile,helper_images=getattr(args,'helper_image',()),startup_only=True)
        if not all(any(c['check']==name and c['status']=='pass' for c in preliminary['checks']) for name in ('source_storage','source_images')) or not profile and not preliminary['ready_for_startup']:
            raise LabError('Startup preflight blocked; run labctl preflight --json. No workload was scaled.')
        if owned(record) and record.get('profile_sha256')!=digest:raise LabError('Stop the owned supervisor before changing its dependency profile.')
        if profile:
            if preliminary.get('deployed_profile')!='witnessed-audit-v1':raise LabError('Supervision cannot enroll a local store; review activation separately.')
            operations.collector_settings(profile,operations_host(),port)
            operations.startup_witness(operations_host(),ctx,profile)
            # The temporary check tunnel is owned by this start call, never adopted by PID.
            if port_busy(profile['witness']['local_port']):
                if not owned(record):raise LabError('Unmanaged witness listener; startup refused.')
                operations.witness_head(operations_host(),profile)
            else:
                with subprocess.Popen(['kubectl','--context',ctx,'-n',profile['witness']['namespace'],'port-forward','--address','127.0.0.1','deployment/'+profile['witness']['deployment'],str(profile['witness']['local_port'])+':'+str(profile['witness']['remote_port'])],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as tunnel:
                    try:
                        deadline=time.monotonic()+20
                        while True:
                            try:operations.witness_head(operations_host(),profile);break
                            except operations.OperationsError:
                                if time.monotonic()>=deadline:raise
                                time.sleep(.3)
                    finally:terminate_child(tunnel)
        rc, _, error = run(ns(ctx, 'get', 'deployment', DEPLOYMENT))
        if rc:
            raise LabError('The lab is not installed. Run make images and make deploy first; startup does not initialize or replace key storage.')
        rc, _, error = run(ns(ctx, 'scale', f'deployment/{DEPLOYMENT}', '--replicas=1'))
        if rc:
            raise LabError(error)
        rc, out, error = run(ns(ctx, 'rollout', 'status', f'deployment/{DEPLOYMENT}', '--timeout=180s'), 190)
        if rc:
            raise LabError((error or out) + '\nRun make diagnose.')
        if not owned(record):
            if port_busy(port):
                raise LabError(f'Port {port} is already occupied by an unmanaged process. Stop an old make serve manually or use --port; nothing was killed.')
            marker = uuid.uuid4().hex
            log = STATE / 'supervisor.log'
            if log.exists() and log.stat().st_size > 2 << 20:
                os.replace(log, STATE / 'supervisor.previous.log')
            with open(log, 'a') as output:
                os.chmod(log, 0o600)
                process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '_supervise', '--context', ctx, '--port', str(port), '--owner', marker]+(['--profile',profile_path,'--profile-sha',digest] if profile else []), stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
            record = {'pid': process.pid, 'owner': marker, 'context': ctx, 'port': port,'profile_sha256':digest}
            write_json(CONTROL, record)
        end = time.monotonic() + 30
        while time.monotonic() < end:
            if health(port) and (not profile or (read_json(STATE/'dependency-state.json').get('owner')==record.get('owner') and read_json(STATE/'dependency-state.json').get('ready') is True)):
                (STATE / 'kube-context').write_text(ctx + '\n')
                print(f'Lab started: http://localhost:{port}/\nGuides: http://localhost:{port}/docs/\nContext: {ctx}; namespace: {NAMESPACE}\nWebsite supervisor runs independently of this terminal. Keys and configuration are preserved.')
                return
            if not owned(record):
                break
            time.sleep(.5)
        stop_owned(record)
        raise LabError('Website or configured dependencies did not become ready. Workload/storage retained. Inspect .lab/supervisor.log and run make diagnose.')

def stop(args):
    with lock():
        ctx = context(args.context)
        record = read_json(CONTROL)
        if owned(record) and record.get('context') != ctx:
            raise LabError('Supervisor belongs to another context; specify its context to stop it.')
        stopped = stop_owned(record)
        if not owned(record):
            CONTROL.unlink(missing_ok=True)
            FORWARD.unlink(missing_ok=True)
        if args.website_only:
            print('Owned website connection stopped.' if stopped else 'No owned website supervisor was running; stale PID state cleared without killing a process.')
            return
        rc, out, error = run(ns(ctx, 'scale', f'deployment/{DEPLOYMENT}', '--replicas=0'))
        if rc:
            raise LabError('Website stopped, but workload could not be scaled down: ' + (error or out))
        rc, out, error = run(ns(ctx, 'wait', '--for=delete', 'pod', '-l', 'app=hsm-lab', '--timeout=90s'), 100)
        if rc and 'no matching resources' not in (error + out).lower():
            raise LabError('Scale-down requested; pods have not finished stopping: ' + (error or out))
        print('Lab stopped. HSM deployment scaled to zero; PVC, keys, identities, policy, and audit history preserved. Docker and other workloads were not stopped.')

def event(kind, **data):
    print(json.dumps({'at': dt.datetime.now(dt.timezone.utc).isoformat(), 'event': kind, **data}), flush=True)

def supervisor(args):
    stop_event = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop_event.set())
    child = None
    child_log = None
    previous_uid = None
    waiting = False
    dependencies=None
    if getattr(args,'profile',None):
        profile,digest,path=operations.selected_profile(args,operations_host(),args.context)
        if digest!=args.profile_sha:raise LabError('Supervision profile changed before startup.')
        dependencies=operations.Children(operations_host(),args.context,profile,digest,path,args.owner,args.port)
    try:
        event('supervisor_started', context=args.context, port=args.port)
        # Parent records ownership after spawning this detached process.
        stop_event.wait(.3)
        while not stop_event.is_set():
            record = read_json(CONTROL)
            if record.get('owner') != args.owner or record.get('pid') != os.getpid():
                break
            if dependencies:
                try:dependencies.tick()
                except operations.OperationsError:
                    event('dependency_supervision_stopped',reason='profile_changed_or_unreadable');break
            rc, output, error = run(ns(args.context, 'get', 'pods', '-l', 'app=hsm-lab', '-o', 'json'), 12)
            uid = None
            if rc == 0:
                for pod in json.loads(output).get('items', []):
                    if not pod['metadata'].get('deletionTimestamp') and any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in pod.get('status', {}).get('conditions', [])):
                        uid = pod['metadata']['uid']
                        break
            if child and (child.poll() is not None or uid != previous_uid):
                event('forward_reconnecting', reason='pod_changed_or_process_exited', previous_pod=previous_uid)
                terminate_child(child)
                child = None
                child_log.close()
            if uid and child is None:
                log = STATE / 'port-forward.log'
                if log.exists() and log.stat().st_size > 2 << 20:
                    os.replace(log, STATE / 'port-forward.previous.log')
                child_log = open(log, 'a')
                os.chmod(log, 0o600)
                child = subprocess.Popen(['kubectl', '--context', args.context, '-n', NAMESPACE, 'port-forward', '--address', '127.0.0.1', f'service/{DEPLOYMENT}', f'{args.port}:8080'], stdin=subprocess.DEVNULL, stdout=child_log, stderr=subprocess.STDOUT, start_new_session=True)
                previous_uid = uid
                write_json(FORWARD, {'pid': child.pid, 'supervisor_pid': os.getpid(), 'owner': args.owner, 'pod_uid': uid})
                event('forward_started', pid=child.pid, pod_uid=uid)
                waiting = False
            elif not uid and not waiting:
                event('waiting_for_ready_pod', context=args.context)
                waiting = True
            stop_event.wait(3)
    finally:
        if dependencies:dependencies.stop()
        if child:
            terminate_child(child)
        if child_log:
            child_log.close()
        if read_json(FORWARD).get('owner') == args.owner:
            FORWARD.unlink(missing_ok=True)
        event('supervisor_stopped')

def terminate_child(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()

def redact(text):
    text = re.sub(r'(?i)(Bearer\s+)\S+', r'\1[REDACTED]', text)
    text = re.sub(r'AGE-SECRET-KEY-[A-Z0-9]+', '[REDACTED AGE IDENTITY]', text)
    text = re.sub(r'(?i)((?:pin|so_pin|new_pin|credential|password|secret)\s*[=:]\s*)(?:"[^"]*"|\S+)', r'\1[REDACTED]', text)
    return text

def diagnose(args):
    ctx = context(args.context)
    port = local_port(read_json(CONTROL), args.port)
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    directory = ROOT / 'outputs' / f'diagnosis-{stamp}-{uuid.uuid4().hex[:6]}'
    directory.mkdir(parents=True, mode=0o700)
    report = snapshot(ctx, port)
    (directory / 'status.json').write_text(json.dumps(report, indent=2) + '\n')
    checks = {
        'docker.txt': ['docker', 'info', '--format', '{{.OSType}}/{{.Architecture}}'],
        'nodes.txt': kube(ctx, 'get', 'nodes', '-o', 'wide'),
        'workload.txt': ns(ctx, 'get', 'pods,pvc,svc,deploy', '-o', 'wide'),
        'events.txt': ns(ctx, 'get', 'events', '--sort-by=.metadata.creationTimestamp'),
        'hsm.log': ns(ctx, 'logs', f'deployment/{DEPLOYMENT}', '-c', 'hsm', '--timestamps', '--tail=200'),
        'previous-hsm.log': ns(ctx, 'logs', f'deployment/{DEPLOYMENT}', '-c', 'hsm', '--previous', '--timestamps', '--tail=100'),
        'resources.txt': ns(ctx, 'top', 'pod'),
    }
    for name, command in checks.items():
        rc, out, error = run(command, 15)
        (directory / name).write_text(redact(f'Exit code: {rc}\n{out}\n{error}\n'))
    for name in ('supervisor.log', 'port-forward.log'):
        p = STATE / name
        if p.exists():
            with p.open('rb') as f:
                f.seek(max(0, p.stat().st_size - 65536))
                text = f.read().decode(errors='replace')
            (directory / name).write_text(redact(text))
    for p in directory.iterdir():
        os.chmod(p, 0o600)
    print(f'Diagnostic bundle: {directory}\nState: {report["state"]}\nNo keys, PIN files, bootstrap credentials, Secrets, kubeconfig, or raw environment were collected. Common secret markers are redacted from logs; review logs before sharing.')
    for issue in report['issues']:
        print('- ' + issue)

def observe(args):
    ctx = context(args.context)
    if args.command == 'logs':
        command = ns(ctx, 'logs', f'deployment/{DEPLOYMENT}', '-c', args.container, '--timestamps', f'--tail={args.tail}')
        if args.previous:
            command.append('--previous')
        if args.follow:
            command.append('--follow')
            command = [a for a in command if a != '--request-timeout=10s']
    elif args.command == 'events':
        command = ns(ctx, 'get', 'events', '--sort-by=.metadata.creationTimestamp')
    elif args.command == 'audit':
        if credential_file(ctx):
            print(json.dumps(host_management(ctx, 'audit', port=args.port), indent=2))
            return 0
        command = ns(ctx, 'exec', f'deployment/{DEPLOYMENT}', '-c', 'hsm', '--', 'hsmctl', '--token-file', '/data/bootstrap-admin.key', 'audit')
    else:
        print('Configured requests/limits:')
        rc, output, error = run(ns(ctx, 'get', 'deployment', DEPLOYMENT, '-o', 'json'))
        if rc:
            raise LabError(error)
        for c in json.loads(output)['spec']['template']['spec']['containers']:
            print(json.dumps({'container': c['name'], 'resources': c.get('resources', {})}))
        rc, output, error = run(ns(ctx, 'top', 'pod'))
        print(output if rc == 0 else 'Live usage unavailable (metrics-server may be absent): ' + error)
        return 0
    return subprocess.call(command)

def probe(args):
    ctx = context(args.context)
    command = ns(ctx, 'exec', '-i', f'deployment/{DEPLOYMENT}', '-c', 'hsm', '--', 'hsmctl', '--token-file', '/data/bootstrap-admin.key')
    payload = None
    if args.token:
        if args.pin_file:
            path = Path(args.pin_file)
            try:
                info = path.stat()
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                    raise LabError('PIN file must be a regular file with no group/other permissions (chmod 600).')
                pin = path.read_text().rstrip('\r\n')
            except OSError:
                raise LabError('Cannot read the private PIN file.') from None
        else:
            pin = getpass.getpass('Token normal-user PIN: ')
        if not pin:
            raise LabError('A nonempty user PIN is required for private inventory.')
        payload = json.dumps({'token': args.token, 'pin': pin})
        command += ['request', 'POST', '/api/v1/probe', '-']
        pin = None
    else:
        if args.pin_file:
            raise LabError('--pin-file requires --token SERIAL.')
        command += ['probe']
    if credential_file(ctx):
        report = host_management(ctx, 'probe', payload, getattr(args, 'port', None))
        payload = None
    else:
        # stdin is the sole transport for PINs; never print request bodies or argv secrets.
        try:
            result = subprocess.run(command, input=payload, capture_output=True, text=True, timeout=100)
        except subprocess.TimeoutExpired:
            raise LabError('Probe timed out; inspect audit and gateway health before retrying.') from None
        except FileNotFoundError:
            raise LabError('kubectl is not installed.') from None
        finally:
            payload = None
        if result.returncode:
            raise LabError('Probe failed. ' + redact(result.stdout or result.stderr).strip())
        try:
            report = json.loads(result.stdout)
        except ValueError:
            raise LabError('Invalid probe response.') from None
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f'Algorithm probe · {ctx}/{NAMESPACE} · {report["generated_at"]}')
        print('Engine: ' + report['engine'])
        print('Supported mechanisms (live gateway, filtered by policy):')
        for token in report['tokens']:
            print(f'  {token["label"]} [{token["serial"]}]')
            for m in token['mechanisms']:
                print(f'    {m["name"]} · {m["pkcs11"] or m["hex"]} · {", ".join(m["operations"])}')
            print('  Inventory: ' + token['inventory_scope'])
        print('Existing key objects:')
        for key in report['key_types']:
            detail = '-' + key['parameter_set'] if key.get('parameter_set') else ' ' + key['curve'] if key.get('curve') else f' {key["bits"]} bits' if key.get('bits') else ''
            print(f'  {key["token"]} · {key["algorithm"]}{detail} · {key["class"]} · {key["objects"]} object(s)')
        if not report['key_types']:
            print('  No key objects visible within the reported inventory scopes.')
        usage = report['usage']
        print(f'Usage across {usage["retained_records"]} retained audit records, through ID {usage["through_audit_id"]}:')
        for entry in usage['entries']:
            print(f'  {entry["token"]} · {entry["name"]} · {entry["function"]}: {entry["confirmed_executions"]} executions ({entry["legacy_inferred_executions"]} legacy inferred), {entry["historical_unclassified_calls"]} historical unclassified, {entry["buffer_queries"]} queries, {entry["denied_calls"]} denied, {entry["failed_calls"]} failed, {entry["unresolved_calls"]} unresolved')
        if not usage['entries']:
            print('  No matching operation evidence in retained history.')
        for note in report['notes']:
            print('Note: ' + note)
    return 0

def reminders(args):
    import importlib.util
    spec = importlib.util.spec_from_file_location('reminder_check', ROOT / 'scripts/reminder_check.py')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    ctx = context(args.context)
    credential = credential_file(ctx)
    if credential is None:
        raise LabError('Configure an individual management credential before checking personal reminders.')
    try:
        report = helper.collect(ctx, NAMESPACE, credential, STATE,
            lambda: host_management(ctx, 'reminders', port=args.port), notify=args.notify)
    except helper.ReminderError as e:
        raise LabError(str(e)) from None
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f'Rotation reminders for {report["owner"]}: {report["source"]} metadata')
        if report['stale']:
            print('Live dates could not be refreshed; this snapshot may be stale.')
        for item in report['alerts']:
            print(json.dumps(item))
        if not report['alerts']:
            print('No new reminder alerts.' if args.notify else 'No reminders need attention.')
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', choices=['reminders', 'configure', 'start', 'stop', 'status', 'diagnose', 'logs', 'events', 'resources', 'audit', 'probe', 'monitor','health','preflight','configure-supervision','boot', '_supervise'], metavar='{reminders,configure,start,stop,status,diagnose,logs,events,resources,audit,probe,monitor,health,preflight,configure-supervision,boot}')
    p.add_argument('--context')
    p.add_argument('--port', type=int)
    p.add_argument('--json', action='store_true')
    p.add_argument('--notify', action='store_true', help='reminders/health: emit deduplicated alerts; not proof of human delivery')
    p.add_argument('--notification-backend',choices=['stdout','desktop'],default='stdout',help='health only: fixed-text desktop submission is opt-in')
    p.add_argument('--repeat-seconds',type=int,default=3600,help='health only: repeat persistent alerts after 60..86400 seconds')
    p.add_argument('--test-notification',action='store_true',help='health only: submit one fixed test message; no lab reads or mutations')
    p.add_argument('--token', help='token serial for authenticated key metadata in a probe')
    p.add_argument('--credential-file', help='private credential path for configure')
    p.add_argument('--pin-file', help='private user PIN file; requires --token')
    p.add_argument('--website-only', action='store_true', help='stop only the owned website connection')
    p.add_argument('--container', choices=['hsm', 'client'], default='hsm')
    p.add_argument('--tail', type=int, default=100)
    p.add_argument('--follow', action='store_true')
    p.add_argument('--previous', action='store_true')
    p.add_argument('--interval', type=float, default=5)
    p.add_argument('--count', type=int, default=0, help='monitor samples; zero means until Ctrl-C')
    p.add_argument('--wait-seconds',type=int,default=300,help='boot only: wait for Docker without creating or replacing a cluster')
    p.add_argument('--stage',choices=['startup','activation','operations'],default='activation',help='preflight exit-status readiness gate')
    p.add_argument('--profile',help='private context-bound dependency profile; never enrolls a store')
    p.add_argument('--profile-sha',help=argparse.SUPPRESS)
    p.add_argument('--helper-image',action='append',default=[],help='preflight image-cache check before maintenance')
    p.add_argument('--output',help='new private metadata report path')
    p.add_argument('--owner', help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if args.port is not None and not 1024 <= args.port <= 65535:
        p.error('--port must be 1024..65535')
    if args.tail < 0 or args.tail > 10000 or args.interval < 1 or args.count < 0:
        p.error('tail must be 0..10000, interval >=1, count >=0')
    try:
        if args.command == '_supervise':
            if not args.owner or not args.context or args.port is None:
                p.error('supervisor requires explicit ownership/context/port')
            supervisor(args)
        elif args.command=='health':
            import health_check
            if not 60<=args.repeat_seconds<=86400:raise LabError('health repeat interval must be 60..86400 seconds')
            if args.test_notification:
                if not args.notify:raise LabError('test notification requires explicit --notify')
                result=health_check.notify_backend('test','active',args.notification_backend)
                report={'version':1,'test_notification':True,'ready':result['accepted'],'notification_attempt':result,'lab_mutation_performed':False,'human_delivery_confirmed':False}
            else:
                ctx=context(args.context);port=local_port(read_json(CONTROL),args.port)
                profile,digest,_=operations.selected_profile(args,operations_host(),ctx)
                report=health_check.observe(operations_host(),ctx,port,profile)
                report['events']=[]
                if args.notify:
                    try:report['events']=health_check.emit(report,STATE/'health-notifications',{'context':ctx,'namespace':NAMESPACE,'profile_sha256':digest},args.notification_backend,args.repeat_seconds)
                    except (health_check.HealthError,OSError,ValueError):raise LabError('Health notification state/delivery failed; inspect private monitoring state.') from None
            print(json.dumps(report,indent=2))
            return 0 if report['ready'] and all(item['accepted'] for item in report.get('events',[])) else 1
        elif args.command=='preflight':
            ctx=context(args.context);port=local_port(read_json(CONTROL),args.port)
            profile,_,_=operations.selected_profile(args,operations_host(),ctx)
            result=operations.preflight(operations_host(),ctx,port,profile,args.helper_image)
            if args.output:
                path=Path(args.output).expanduser().absolute()
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'w') as f:json.dump(result,f,indent=2);f.flush();os.fsync(f.fileno())
                parent=os.open(path.parent,os.O_RDONLY);os.fsync(parent);os.close(parent)
            print(json.dumps(result,indent=2));return 0 if result[{'startup':'ready_for_startup','activation':'ready_for_enrollment','operations':'ready_for_operations'}[args.stage]] else 1
        elif args.command=='configure-supervision':
            if not args.profile:raise LabError('configure-supervision requires a private --profile file')
            ctx=context(args.context);profile,digest,path=operations.selected_profile(args,operations_host(),ctx)
            write_json(STATE/'supervision-profile.json',{'version':1,'context':ctx,'profile_file':path,'profile_sha256':digest})
            print('Supervision profile reference saved; no services or source authority were changed.')
        elif args.command == 'reminders':
            return reminders(args)
        elif args.command == 'configure':
            return configure_management(args)
        elif args.command=='boot':
            if args.wait_seconds<1 or args.wait_seconds>1800:raise LabError('boot wait must be 1..1800 seconds')
            deadline=time.monotonic()+args.wait_seconds
            while not docker_ready():
                if time.monotonic()>=deadline:raise LabError('Docker did not become ready; no workload/storage was changed')
                time.sleep(2)
            start(args)
        elif args.command == 'start':
            start(args)
        elif args.command == 'stop':
            stop(args)
        elif args.command == 'probe':
            return probe(args)
        elif args.command == 'diagnose':
            diagnose(args)
        elif args.command in ('status', 'monitor'):
            ctx = context(args.context)
            port = local_port(read_json(CONTROL), args.port)
            count = 0
            while True:
                result = snapshot(ctx, port)
                if args.json:
                    print(json.dumps(result, indent=2), flush=True)
                else:
                    print(f'[{ctx}/{NAMESPACE}] {result["state"]}; website={result["website_reachable"]}; workload={result["deployment_ready"]}; storage={result["storage_bound"]}; owned supervisor={result["supervisor_owned"]}', flush=True)
                    for issue in result['issues']:
                        print('- ' + issue, flush=True)
                count += 1
                if args.command == 'status':
                    return 0 if result['state'] == 'ready' else 1
                if args.count and count >= args.count:
                    return 0
                time.sleep(args.interval)
        else:
            return observe(args)
        return 0
    except (LabError,operations.OperationsError) as error:
        print('HSM Lab: ' + str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nStopped waiting/observing.', file=sys.stderr)
        return 130

if __name__ == '__main__':
    raise SystemExit(main())
