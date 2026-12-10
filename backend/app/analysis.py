"""Bounded, read-only forensic adapters. No extracted content is executed."""
import hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
from .db import Session, Job, Image, Artifact
from .artifacts import enrich

# Volatility creates its cache during import, before CLI cache options apply.
_cache = str(Path(os.getenv('VOLATILITY_CACHE_ROOT','data/cache')).resolve())
Path(_cache).mkdir(parents=True, exist_ok=True)
os.environ['XDG_CACHE_HOME'] = _cache
if sys.platform == 'win32': os.environ['APPDATA'] = _cache

PLUGINS = {'info':'windows.info.Info','processes':'windows.pslist.PsList','scan':'windows.psscan.PsScan','tree':'windows.pstree.PsTree','cmdline':'windows.cmdline.CmdLine','environment':'windows.envars.Envars','dlls':'windows.dlllist.DllList','handles':'windows.handles.Handles','malfind':'windows.malfind.Malfind','network':'windows.netscan.NetScan','modules':'windows.modules.Modules','drivers':'windows.driverscan.DriverScan','hives':'windows.registry.hivelist.HiveList'}
PLUGINS['registry']='windows.registry.printkey.PrintKey'
STARTER = 'rule MemoryScope_Harmless_Test : synthetic { strings: $a = "MEMORYSCOPE_BENIGN_TEST" condition: $a }'
def hashes(path):
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(1024*1024), b''): sha.update(block); md5.update(block)
    return sha.hexdigest(), md5.hexdigest()
def extract_iocs(path, limit=10000,check=None):
    import ipaddress
    patterns = {'url':rb'https?://[^\s<>"\x00]{3,200}', 'email':rb'[\w.+-]{1,64}@[\w.-]{1,120}\.[a-zA-Z]{2,20}', 'ipv4':rb'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', 'domain':rb'\b(?:[a-zA-Z0-9-]{1,63}\.){1,5}(?:com|net|org|io|edu|gov)\b', 'hash':rb'\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b','path':rb'[A-Za-z]:\\[^\x00\r\n<>"|]{3,200}'}
    found, seen, offset, tail = [], set(), 0, b''
    with open(path,'rb') as f:
        while block := f.read(1024*1024):
            if check: check()
            data = tail+block; base=offset-len(tail)
            safe_end=len(data) if offset+len(block)>=os.path.getsize(path) else len(data)-1024
            for kind, pattern in patterns.items():
                for match in re.finditer(pattern,data):
                    if match.start()>=safe_end: continue
                    value=match[0].decode('ascii',errors='replace')
                    if kind=='ipv4':
                        try: ipaddress.ip_address(value)
                        except ValueError: continue
                    if (kind,value) not in seen:
                        seen.add((kind,value)); found.append({'type':kind,'value':value,'offset':base+match.start()})
                        if len(found)>=limit: return {'rows':found,'truncated':True}
            offset+=len(block); tail=data[-1024:]
    return {'rows':found,'truncated':False}
def extract_strings(path,limit=10000,check=None):
    rows=[]; seen=set(); tail=b''; offset=0
    with open(path,'rb') as f:
        while block:=f.read(1024*1024):
            if check: check()
            data=tail+block; base=offset-len(tail)
            safe_end=len(data) if offset+len(block)>=os.path.getsize(path) else len(data)-1024
            for encoding,pattern in [('ascii',rb'[\x20-\x7e]{6,512}'),('utf-16-le',rb'(?:[\x20-\x7e]\x00){6,256}')]:
                for match in re.finditer(pattern,data):
                    if match.start()>=safe_end:continue
                    value=match[0].decode(encoding)
                    if value not in seen:
                        seen.add(value); rows.append({'encoding':encoding,'value':value,'offset':base+match.start()})
                        if len(rows)>=limit:return {'rows':rows,'truncated':True}
            offset+=len(block); tail=data[-1024:]
    return {'rows':rows,'truncated':False}
def yara_scan(path, source):
    import yara
    rules=yara.compile(source=source)
    matches=rules.match(filepath=path,timeout=60)
    return {'rows':[{'rule':m.rule,'tags':m.tags,'strings':[{'identifier':s.identifier,'offsets':[i.offset for i in s.instances[:100]]} for s in m.strings]} for m in matches]}
def capabilities():
    try:
        from volatility3 import framework
        from volatility3.framework import contexts
        import volatility3.plugins
        framework.import_files(volatility3.plugins, True)
        available=framework.list_plugins()
        return {k:v for k,v in PLUGINS.items() if v in available}
    except ImportError: return {}
def run_job(job_id, source=None, options=None):
    with Session() as db:
        job=db.get(Job,job_id)
        if job.status=='cancelled': return
        image=db.get(Image,job.image_id); job.status='running'; db.commit()
        options=options or {}; source_path=image.path
        if options.get('artifact_id'):
            artifact=db.get(Artifact,options['artifact_id']); source_path=artifact.path
        deadline=time.monotonic()+int(os.getenv('ANALYSIS_TIMEOUT','600'))
        def checkpoint():
            db.refresh(job)
            if job.status=='cancelled': raise RuntimeError('Analysis cancelled')
            if time.monotonic()>deadline: raise TimeoutError('Analysis timed out')
        try:
            if job.plugin=='iocs': result=extract_iocs(source_path,check=checkpoint)
            elif job.plugin=='strings': result=extract_strings(source_path,check=checkpoint)
            elif job.plugin=='yara': result=yara_scan(source_path,source or STARTER)
            else:
                plugin=PLUGINS[job.plugin]
                if plugin not in capabilities().values(): raise RuntimeError('Requested plugin is unavailable in this Volatility installation')
                with tempfile.TemporaryFile(dir=_cache) as out, tempfile.TemporaryFile(dir=_cache) as err:
                    proc=subprocess.Popen([sys.executable,'-c','from volatility3.cli import main; main()','-q',*(['--offline'] if os.getenv('VOLATILITY_OFFLINE','true')=='true' else []),'-r','json','-f',image.path,plugin,*(['--key',options.get('registry_key','')] if job.plugin=='registry' else [])],stdout=out,stderr=err)
                    deadline=time.monotonic()+int(os.getenv('ANALYSIS_TIMEOUT','600'))
                    try:
                        while proc.poll() is None:
                            time.sleep(.5)
                            db.refresh(job)
                            if job.status=='cancelled': raise RuntimeError('Analysis cancelled')
                            if time.monotonic()>deadline: raise TimeoutError('Analysis timed out')
                            if out.tell()>32*1024*1024 or err.tell()>2*1024*1024: raise RuntimeError('Analysis output limit exceeded')
                    finally:
                        if proc.poll() is None: proc.kill(); proc.wait()
                    err.seek(0); log=err.read(200000).decode(errors='replace')
                    if proc.returncode: raise RuntimeError(log or 'Volatility failed; check image compatibility and symbols')
                    out.seek(0); result={'rows':json.load(out),'limitations':'Historical memory artifacts require investigator interpretation.'}; job.log=log
            db.refresh(job)
            if job.status!='cancelled':
                import importlib.metadata
                result['source_artifact_id']=options.get('artifact_id')
                if job.plugin=='yara': result['rule_sha256']=hashlib.sha256((source or STARTER).encode()).hexdigest(); result['rule_source']=source or STARTER
                if job.plugin=='registry': result['registry_key']=options.get('registry_key')
                if job.plugin in PLUGINS: result['engine_version']=importlib.metadata.version('volatility3')
                elif job.plugin=='yara': result['engine_version']=importlib.metadata.version('yara-python')
                job.result=enrich(job.plugin,result); job.status='completed'
        except Exception as exc:
            db.refresh(job)
            if job.status!='cancelled': job.status='failed'
            job.log=str(exc)[:200000]
        db.commit()
