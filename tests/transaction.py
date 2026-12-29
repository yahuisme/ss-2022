from pathlib import Path
import subprocess, json, shutil, sys, tempfile, os
HERE=Path(__file__).resolve().parent
TEMP=tempfile.TemporaryDirectory(prefix='ss2022-transaction-')
ROOT=Path(TEMP.name)
os.environ['SS_TEST_ROOT']=str(ROOT)
shutil.copyfile(HERE/'harness.sh',ROOT/'harness.sh')
config={'server':'::','server_port':8388,'password':'AAAAAAAAAAAAAAAAAAAAAA==','method':'2022-blake3-aes-128-gcm','custom':{'keep':True}}
CASES=[]
def run(case, fresh=False, active=True, dropin=False, orphan=False, version='1.0.0'):
 if not CASES:
  subprocess.run([sys.executable,str(HERE/'build_harness.py')],check=True,stdout=subprocess.DEVNULL)
  subprocess.run(['bash','-n',str(ROOT/'actual-functions.sh')],check=True)
 CASES.append(case)
 r=ROOT/'runs'/case
 if r.exists(): shutil.rmtree(r)
 for d in ['tmp','bin','system']: (r/d).mkdir(parents=True,exist_ok=True)
 (r/'tty').touch()
 if not fresh:
  (r/'config').mkdir(); (r/'bin/ss-rust').write_text('OLD_BINARY\n'); (r/'config/ver.txt').write_text(version+'\n')
  c=r/'config/config.json'; c.write_text(json.dumps(config)); c.chmod(0o600)
  (r/'system/ss-rust.service').write_text('[Service]\nUser=root\nExecStart='+str(r/'bin/ss-rust')+'\n')
  if active: (r/'active').touch(); (r/'enabled').touch()
 if dropin:
  d=r/'system/ss-rust.service.d'; d.mkdir(); (d/'override.conf').write_text('[Service]\nExecStart=/bin/true\n')
 if orphan: (r/'orphan').touch()
 if case.startswith('legacy_'):
  (r/'system/ss-rust.service').write_text('[Service]\nUser=nobody\n')
  c.chmod(0o644); c.parent.chmod(0o700)
 if case=='linked_unit_rollback':
  unit=r/'system/ss-rust.service'; unit.rename(r/'system/custom.service'); unit.symlink_to('custom.service')
 if case=='modify_restart_failure':
  (r/'before-inodes').write_text(json.dumps({p:(r/p).stat().st_ino for p in ('bin/ss-rust','config/ver.txt','system/ss-rust.service')}))
 if case in ('keep_missing_server','interactive_invalid_server'):
  c.write_text(json.dumps({k:v for k,v in config.items() if k!='server'}))
 elif case=='interactive_repair':
  c.write_text(json.dumps({'server':'::','custom':config['custom']}))
 elif case=='keep_invalid_config':
  c.write_text('{}\n{}\n')
 elif case.startswith('interactive_invalid_'):
  c.write_text({'empty':'', 'broken':'{', 'multiple':'{}\n{}', 'array':'[]'}[case.split('_')[-1]])
 if case=='dangling_dropin':
  (r/'system/ss-rust.service.d').symlink_to('absent')
 if case=='invalid_version_path':
  ver=r/'config/ver.txt'; ver.unlink(); ver.mkdir()
 if case in ('older_latest','stopped_update'):
  actual='1.25.10' if case=='older_latest' else version
  binary=r/'bin/ss-rust'; binary.write_text(f'#!/bin/sh\necho shadowsocks {actual}\n'); binary.chmod(0o755)
 p=subprocess.run(['bash',str(ROOT/'harness.sh'),case],text=True,capture_output=True,timeout=10)
 (r/'stdout.log').write_text(p.stdout); (r/'stderr.log').write_text(p.stderr)
 assert p.returncode==0,(case,p.returncode,p.stderr)
 assert 'MENU_RETURNED' in p.stdout,(case,p.stdout,p.stderr)
 return r,p

def legacy_access():
 for case in ('legacy_update','legacy_rollback'):
  r,p=run(case)
  c=r/'config/config.json'
  assert c.read_bytes()==(r/'tmp/old-config').read_bytes() and (r/'active').exists(),p.stderr
  assert not (r/'tmp/KEEP').exists()
  if case=='legacy_rollback':
   assert (r/'restart-failed').exists() and '正在恢复' in p.stderr,p.stderr
   assert c.stat().st_mode & 0o777 == 0o644 and c.parent.stat().st_mode & 0o777 == 0o700
  else:
   assert (r/'bin/ss-rust').read_text()=='NEW_BINARY\n' and not c.stat().st_mode & 0o007,p.stderr
   assert c.parent.stat().st_mode & 0o777 == 0o710

def interactive_install():
 for kind in ('empty','broken','multiple','array','server'):
  r,p=run('interactive_invalid_'+kind)
  assert (r/'active').exists() and not (r/'systemctl.log').exists(),kind
  assert '配置文件格式错误' in p.stderr and not (r/'tmp/old-config').exists(),kind
  assert not (r/'actions.log').exists() and (r/'bin/ss-rust').read_text()=='OLD_BINARY\n',kind
 r,p=run('interactive_repair')
 assert '安装完成' in p.stderr and json.loads((r/'config/config.json').read_text())==dict(config,server_port=8390),p.stderr
 for case in ('interactive_cancel','interactive_success','interactive_race'):
  r,p=run(case)
  assert 'prompt after stop' not in p.stderr and (r/'active').exists(),p.stderr
  assert (r/'retried').exists() and '8391' in p.stderr,p.stderr
  if case=='interactive_cancel':
   assert '输入已终止' in p.stderr and not (r/'tmp/old-config').exists(),p.stderr
   assert 'stop ss-rust' not in (r/'systemctl.log').read_text(),p.stderr
  else:
   assert (r/'ports').read_text().splitlines() == ['busy 8391','stopped 8388'],p.stderr
   assert (r/'decodes').read_text().splitlines()==['decode'],p.stderr
   if case=='interactive_race':
    assert '端口 8388 已被占用' in p.stderr and '正在恢复' in p.stderr,p.stderr
    assert (r/'bin/ss-rust').read_text()=='OLD_BINARY\n' and not (r/'tmp/KEEP').exists()
   else:
    assert '安装完成' in p.stderr and json.loads((r/'config/config.json').read_text())==config,p.stderr

def metadata():
 r,p=run('mode_rollback')
 assert (r/'config/config.json').stat().st_mode&0o777==0o600,'rollback widened config mode to '+oct((r/'config/config.json').stat().st_mode&0o777)
 for name,path in [('binary','bin/ss-rust'),('version','config/ver.txt'),('config','config/config.json'),('service','system/ss-rust.service')]:
  a=(r/path).stat(); b=(r/('tmp/old-'+name)).stat()
  assert (a.st_mode,a.st_uid,a.st_gid,a.st_mtime_ns)==(b.st_mode,b.st_uid,b.st_gid,b.st_mtime_ns),(name,'metadata changed')
 assert not (r/'tmp/KEEP').exists()
 assert (r/'active').exists()

def orphan():
 r,p=run('orphan_cli_uninstall',fresh=True,orphan=True)
 assert not (r/'orphan').exists(),'uninstall left external ss-rust process running'
 assert '卸载完成' in p.stderr

def rollback_orphans():
 for case in ('rollback_orphan_missing_unit', 'rollback_orphan_existing_unit'):
  r,p=run(case,fresh=case.endswith('missing_unit'))
  assert (r/'tmp/KEEP').exists(),p.stderr
  assert (r/'bin/ss-rust').read_text()=='NEW_BINARY\n'
  assert (r/'orphan').exists()
  assert (r/'kill.log').read_text()=='-TERM 4243\n'
  if (r/'systemctl.log').exists():
   assert 'restart ss-rust' not in (r/'systemctl.log').read_text()

def dropin():
 r,p=run('dropin_uninstall',fresh=True,dropin=True)
 assert not (r/'system/ss-rust.service.d').exists(),'menu ignored drop-in-only residue'
 r,p=run('stale_dropin_success',fresh=True,dropin=True)
 assert not (r/'bin/ss-rust').exists(),'fresh install accepted unsnapshotted old override'
 assert (r/'system/ss-rust.service.d/override.conf').read_text()=='[Service]\nExecStart=/bin/true\n'

def retained_units():
 r,p=run('stale_unit_dropin',dropin=True)
 assert not (r/'bin/ss-rust').exists()
 assert (r/'system/ss-rust.service.d/override.conf').read_text()=='[Service]\nExecStart=/bin/true\n'
 assert not (r/'tmp/old-service').exists(),'must refuse before snapshot/mutation'
 r,p=run('retained_dropin',dropin=True)
 assert (r/'system/ss-rust.service.d/override.conf').read_text()=='[Service]\nExecStart=/bin/true\n'
 assert (r/'system/ss-rust.service').read_bytes()==(r/'tmp/old-service').read_bytes()
 assert (r/'active').exists()

def stopped_stale_unit():
 r,p=run('stopped_stale_unit',active=False)
 assert (r/'bin/ss-rust').read_text()=='NEW_BINARY\n'
 assert (r/'system/ss-rust.service').exists()
 assert not (r/'active').exists(),'rebuilding stopped stale unit started service'
 assert not (r/'enabled').exists(),'rebuilding stopped stale unit changed enablement'

def active_stale_unit_rollback():
 r,p=run('stale_unit_install_failure')
 assert (r/'install-failed').exists() and '正在恢复原有安装' in p.stderr,p.stderr
 assert not (r/'stop-missing-unit').exists(),p.stderr
 assert not (r/'bin/ss-rust').exists()
 assert (r/'system/ss-rust.service').read_bytes()==(r/'tmp/old-service').read_bytes()
 assert not (r/'active').exists() and (r/'enabled').exists() and (r/'tmp/KEEP').exists(),p.stderr
 assert 'restart ss-rust' in (r/'systemctl.log').read_text()

def stability():
 r,p=run('transient_active')
 assert '[成功]' not in p.stderr,'transient active was reported as a successful restart'
 assert '服务启动失败' in p.stderr

def fresh_restart_failure():
 r,p=run('fresh_restart_failure',fresh=True)
 assert (r/'restart-failed').exists() and '正在恢复原有安装' in p.stderr,p.stderr
 assert not any((r/path).exists() for path in ('active','enabled','bin/ss-rust','config','system/ss-rust.service','tmp/KEEP'))

def linked_unit_rollback():
 r,p=run('linked_unit_rollback')
 assert (r/'restart-failed').exists() and (r/'active').exists(),p.stderr
 unit=r/'system/ss-rust.service'
 assert unit.is_symlink() and unit.readlink().as_posix()=='custom.service','rollback replaced the administrator’s linked unit'

def invalid_uninstall_confirmation():
 r,p=run('invalid_uninstall_confirmation')
 assert (r/'config/config.json').exists() and (r/'active').exists(),p.stderr
 assert '卸载完成' not in p.stderr and not (r/'systemctl.log').exists(),p.stderr

def config_rollback_scope():
 r,p=run('modify_restart_failure')
 assert (r/'restart-failed').exists() and (r/'active').exists(),p.stderr
 assert json.loads((r/'config/config.json').read_text())==config
 assert (r/'config/config.json').stat().st_mode & 0o777 == 0o600
 assert not (r/'tmp/KEEP').exists()
 for path in ('bin/ss-rust','config/ver.txt','system/ss-rust.service'):
  assert (r/path).stat().st_ino==json.loads((r/'before-inodes').read_text())[path],f'unmodified inode replaced: {path}'
 assert sorted(p.name for p in (r/'tmp').glob('old-*'))==['old-config']
 assert not {'daemon-reload','enable ss-rust','disable ss-rust'}.intersection((r/'systemctl.log').read_text().splitlines())

def failed_config_write_leaves_running_service_alone():
 r,p=run('modify_write_failure')
 assert '写入配置失败' in p.stderr and '配置修改成功' not in p.stderr,p.stderr
 assert (r/'active').exists() and (r/'enabled').exists() and not (r/'tmp/KEEP').exists()
 assert (r/'config/config.json').read_text()==json.dumps(config)
 assert (r/'systemctl.log').read_text().splitlines()==['show ss-rust --property=ActiveState']
 assert not (r/'pgrep.log').exists()

def completed_config_rename_failure_restores_without_restart():
 r,p=run('modify_rename_completed')
 assert (r/'renamed').exists() and '写入配置失败' in p.stderr,p.stderr
 assert (r/'config/config.json').read_text()==json.dumps(config),p.stderr
 assert (r/'active').exists() and not (r/'tmp/KEEP').exists()
 assert (r/'systemctl.log').read_text().splitlines()==['show ss-rust --property=ActiveState']

def refuses_unsafe_install_baseline(case, diagnostic):
 r,p=run(case,fresh=case=='dangling_dropin',active=False)
 assert diagnostic in p.stderr,(case,p.stderr)
 assert not (r/'actions.log').exists() and not (r/'tmp/old-binary').exists(),(case,p.stderr)
 assert not (r/'systemctl.log').exists(),(case,p.stderr)

def refuses_keep_invalid_config():
 for case in ('keep_invalid_config','keep_missing_server'):
  refuses_unsafe_install_baseline(case,'配置文件格式错误')

def refuses_dangling_dropin():
 refuses_unsafe_install_baseline('dangling_dropin','残留的 systemd drop-in')

def refuses_invalid_version_path():
 refuses_unsafe_install_baseline('invalid_version_path','安装路径不是普通文件')

def update_does_not_downgrade():
 os.environ['TEST_LATEST_VERSION']='1.25.9'
 try:
  r,p=run('older_latest')
 finally:
  del os.environ['TEST_LATEST_VERSION']
 assert not (r/'actions.log').exists() and not (r/'systemctl.log').exists(),p.stderr
 assert (r/'config/ver.txt').read_text()=='1.0.0\n' and 'shadowsocks 1.25.10' in (r/'bin/ss-rust').read_text()
 assert (r/'active').exists() and '更新完成' not in p.stderr,p.stderr
 r,p=run('stopped_update',active=False,version='2.0.0-rc.1')
 assert (r/'config/ver.txt').read_text()=='2.0.0\n' and '更新完成' in p.stderr,p.stderr

def install_process_safety():
 r,p=run('foreign_install',fresh=True,orphan=True)
 assert (r/'orphan').exists(),'install killed unrelated same-name executable'
 assert not (r/'pkill.log').exists()

def regressions():
 for case in ['backup_failure','download_failure','restart_failure','restore_failure','fresh_success','fresh_stop_failure','fresh_rollback','modify_success','modify_restart_failure','normal_uninstall','repeated','keep_blocks_next','uninstall_install','stopped_update']:
  r,p=run(case,fresh=case.startswith('fresh_'),active=case!='stopped_update')
  if case in ['restore_failure','fresh_stop_failure','keep_blocks_next']:
   assert (r/'tmp/KEEP').exists(),(case,p.stderr)
  else: assert not (r/'tmp/KEEP').exists(),(case,p.stderr)
  if case in ['backup_failure','download_failure','restart_failure','modify_restart_failure']:
   assert (r/'config/config.json').read_text()==json.dumps(config),(case,p.stderr)
   assert (r/'active').exists(),case
  if case=='restore_failure':
   assert not (r/'active').exists(),'incomplete file recovery restarted a mixed installation'
   assert (r/'systemctl.log').read_text().splitlines().count('restart ss-rust')==1
  if case=='repeated':
   assert not (r/'config/config.json').exists()
   assert (r/'bin/ss-rust').read_text()=='NEW_BINARY\n'
   assert not (r/'active').exists()
  if case=='stopped_update': assert not (r/'active').exists()
  if case=='fresh_rollback':
   assert not (r/'active').exists() and not (r/'enabled').exists() and not (r/'system/ss-rust.service').exists()
  if case=='fresh_success': assert (r/'active').exists()
  if case=='normal_uninstall': assert not (r/'config').exists()
  if case=='uninstall_install': assert (r/'active').exists() and (r/'config/config.json').exists()
 for case in ['pgrep_failure','kill_failure','stubborn_process','foreign_process']:
  r,p=run(case,orphan=True)
  assert (r/'orphan').exists(),case
  if case=='foreign_process':
   assert not (r/'kill.log').exists(),case
   assert not (r/'config').exists(),case
  else:
   assert (r/'config/config.json').exists(),case
   assert '卸载完成' not in p.stderr,case
 r,p=run('wrong_main')
 assert '服务启动失败' in p.stderr
 r,p=run('orphan_uninstall',fresh=True,orphan=True)
 assert not (r/'orphan').exists()

if __name__=='__main__':
 for name in (sys.argv[1:] or ['interactive_install','legacy_access','metadata','orphan','rollback_orphans','dropin','retained_units','stopped_stale_unit','active_stale_unit_rollback','stability','fresh_restart_failure','linked_unit_rollback','invalid_uninstall_confirmation','config_rollback_scope','failed_config_write_leaves_running_service_alone','completed_config_rename_failure_restores_without_restart','refuses_keep_invalid_config','refuses_dangling_dropin','refuses_invalid_version_path','update_does_not_downgrade','install_process_safety','regressions']):
  globals()[name](); print('PASS',name)
 print('PASS',len(set(CASES)),'unique transaction scenarios')
