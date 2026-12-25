#!/usr/bin/python
# SPDX-License-Identifier: MIT
"""Copy a backup point to a NAS and retrieve a remote-only one through authenticated APIs."""
import json
import os
from pathlib import Path
import subprocess
import native
import backup
import backup_remote as remote
import generation_registry as registry
import lab_versions
import test_remote_backup as lab
import test_root_api69 as api
from test_remote_rotation import local_point
from test_credential_review import pause_history,restore_history
from test_root_retirement import quiet_maintenance

PROBE='nas-probe.txt'


def lab_point(check,content):
    config=backup.read_config()
    if not Path(config['repository'],'config').exists():backup.initialize()
    before={row['id'] for row in backup.snapshots(config)}
    sources=[Path('/run/lab-restore-point')/name for name in ('system','home','boot','inventory')]
    for folder in sources:folder.mkdir(parents=True,exist_ok=True)
    (sources[3]/'packages.txt').write_text(native.output(['pacman','-Q'])+'\n')
    probe=sources[1]/'enzimos-admin'/PROBE;probe.parent.mkdir(exist_ok=True);probe.write_bytes(content)
    env=dict(PATH='/usr/bin',HOME='/nonexistent',LANG='C.UTF-8',RESTIC_REPOSITORY=config['repository'],RESTIC_PASSWORD_FILE=config['password_file'],GOMAXPROCS='1')
    Path('/backup-source').mkdir(exist_ok=True)
    for folder in sources:
        target=Path('/backup-source')/folder.name;target.mkdir(exist_ok=True);native.run(['mount','--bind',folder,target])
    try:subprocess.run(['restic','--no-cache','backup','--host','enzimos','--tag','enzimos-whole-linux',*[str(Path('/backup-source')/f.name) for f in sources]],env=env,check=True,stdout=subprocess.DEVNULL)
    finally:
        for folder in sources:native.run(['umount',Path('/backup-source')/folder.name])
    added=[row['id'] for row in backup.snapshots(config) if row['id'] not in before];check(len(added)==1,'lab point not created')
    return config,added[0]


def remote_only_point(check,repository,uid,gid,content):
    sources=[Path('/run/nas-only-point')/name for name in ('system','home','boot','inventory')]
    for folder in sources:folder.mkdir(parents=True,exist_ok=True)
    (sources[3]/'packages.txt').write_text(native.output(['pacman','-Q'])+'\n')
    probe=sources[1]/'enzimos-admin'/PROBE;probe.parent.mkdir(exist_ok=True);probe.write_bytes(content)
    env=dict(PATH='/usr/bin',HOME='/nonexistent',LANG='C.UTF-8',RESTIC_REPOSITORY=str(repository/'restic'),RESTIC_PASSWORD_FILE=str(remote.PASSWORD),GOMAXPROCS='1')
    for folder in sources:
        target=Path('/backup-source')/folder.name;target.mkdir(exist_ok=True);native.run(['mount','--bind',folder,target])
    try:subprocess.run(['restic','--no-cache','backup','--host','enzimos','--tag','enzimos-whole-linux',*[str(Path('/backup-source')/f.name) for f in sources]],env=env,check=True,stdout=subprocess.DEVNULL)
    finally:
        for folder in sources:native.run(['umount',Path('/backup-source')/folder.name])
    # The lab writer ran as root; hand the objects to the Samba share's account.
    native.run(['chown','-R',f'{uid}:{gid}',repository/'restic'])
    rows=json.loads(subprocess.check_output(['restic','--no-cache','snapshots','--json'],env=env,text=True))
    return max(rows,key=lambda row:row['time'])['id'],env


def flow(check,repository,uid,gid,point):
    history=pause_history(check);quiet_maintenance(check)
    try:
        config,local=lab_point(check,b'LOCAL-LAB-POINT-FOR-NAS-REPLICATION\n')
        content=b'enzimOS NAS-only restore probe '+os.urandom(24).hex().encode()+b'\n'
        nas,env=remote_only_point(check,repository,uid,gid,content)
        before={row['id'] for row in backup.snapshots(config)};check(nas not in before,'NAS-only point already local')
        selections={'22':{'snapshot':local},'23':{'id':'nas-retrieval','snapshot':nas}}
        api.write_selections(selections);inventory=native.output(['pacman','-Q']);authority=native.authority_identity()
        native.run(['systemctl','start',api.UNIT])
        try:
            api.denials(check);cancelled=api.authenticated(check,'auth-cancel')
            check(not (remote.control_path('backup-retrievals')/'nas-retrieval.json').exists(),'denied/cancelled requests retrieved')
            done=api.authenticated(check,'nas');result=done['result']
            remote_rows=json.loads(subprocess.check_output(['restic','--no-cache','snapshots','--json'],env=env,text=True))
            check(sum(row.get('original')==local for row in remote_rows)==1,'API replication not on the NAS')
            after={row['id'] for row in backup.snapshots(config)}
            check(before<=after and after-before=={result['retrieve']['local_snapshot']},'retrieval did not add exactly one local point')
            ledger={str(p):native.sha(p) for p in (registry.CONTROL/'backend-operations').glob('*.json')}
            native.run(['systemctl','restart',api.UNIT]);completed=api.authenticated(check,'nas-completed')
            check(all(native.sha(Path(p))==v for p,v in ledger.items()),'restart changed ledger records')
            check(native.output(['pacman','-Q'])==inventory and native.authority_identity()==authority,'NAS restore changed packages/authority')
        finally:native.run(['systemctl','stop',api.UNIT])
    finally:restore_history(check,history)
    return {'local_points_added':True,'nas_restore_api':True,'real_polkit_prompts':cancelled['password_prompts']+done['password_prompts']+completed['password_prompts'],
            'api_replicated_to_nas':True,'nas_only_point_retrieved_via_api':True,'retrieval_id_reuse_refused':True,
            'completed_restart_deduplicated':True,'denied_and_cancelled_no_state':True,'lab_points_not_full_system_backup':True}


def run(check,payload):
    # The SMB lab snapshots package inventory, so backend installation must precede it.
    api.install(check,payload);native.run(['systemctl','stop',api.UNIT]);local_point(check)
    return lab.qualify(check,payload,lab_versions.native(),False,lambda repository,uid,gid,point:flow(check,repository,uid,gid,point))
