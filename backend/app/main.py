import csv, hashlib, io, json, os, secrets, ssl, uuid
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
from pathlib import Path
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, StreamingResponse
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from pydantic import BaseModel, Field
from sqlalchemy import select
from .db import Base, engine, Session, User, Token, Case, Image, Job, Record, CaseMember, ResetToken, Rule, Audit, Artifact, now
from .analysis import hashes, capabilities, run_job, PLUGINS, STARTER

ph=PasswordHasher(); pool=ThreadPoolExecutor(max_workers=2); attempts=defaultdict(deque)
storage=Path(os.getenv('STORAGE_DIR','data/evidence')).resolve(); storage.mkdir(parents=True,exist_ok=True)
def storage_usage():
    return sum(p.stat().st_size for directory in (storage,storage.parent/'artifacts') if directory.exists() for p in directory.iterdir() if p.is_file())
def uid(): return str(uuid.uuid4())
def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def serialize(obj): return {c.name:getattr(obj,c.name) for c in obj.__table__.columns if c.name not in ('password','path')}
@asynccontextmanager
async def lifespan(app):
    if os.getenv('APP_ENV','development')=='development': Base.metadata.create_all(engine)
    with Session() as db:
        for j in db.scalars(select(Job).where(Job.status.in_(['queued','running'])) if os.getenv('JOB_BACKEND')!='redis' else []): j.status='failed'; j.log='Worker interrupted; rerun analysis.'
        db.commit()
    yield
app=FastAPI(title='BakarCipher MemoryScope',lifespan=lifespan)
def database():
    with Session() as db: yield db
def current(request:Request,db=Depends(database)):
    token=request.cookies.get('session',''); session=db.get(Token,digest(token))
    if not session or session.expires.replace(tzinfo=timezone.utc)<now(): raise HTTPException(401,'Sign in required')
    user=db.get(User,session.user_id)
    if not user or not user.active: raise HTTPException(401,'Account inactive')
    if request.method not in ('GET','HEAD','OPTIONS') and request.headers.get('X-MemoryScope')!='1': raise HTTPException(403,'Missing request protection header')
    return user
def access(db,user,case_id,write=False):
    case=db.get(Case,case_id)
    if not case or (case.owner!=user.id and user.role not in ('SUPER_ADMIN','FORENSIC_MANAGER') and not db.get(CaseMember,(case_id,user.id))): raise HTTPException(404,'Case not found')
    if write and user.role=='VIEWER': raise HTTPException(403,'Read-only role')
    return case
def record(db,user,case_id,kind,detail):
    db.add(Record(id=uid(),actor=user.id,case_id=case_id,kind=kind,detail=detail)); db.add(Audit(id=uid(),actor=user.id,action=kind,detail={'case_id':case_id,**detail})); db.commit()
class Credentials(BaseModel):
    email:str=Field(min_length=5,max_length=254)
    password:str=Field(min_length=12,max_length=256)
@app.post('/api/auth/register')
def register(body:Credentials,db=Depends(database)):
    email=body.email.strip().lower()
    if '@' not in email: raise HTTPException(422,'Valid email required')
    if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,'Email already registered')
    user=User(id=uid(),email=email,password=ph.hash(body.password),role='INVESTIGATOR'); db.add(user); db.commit()
    return {'message':'Account created'}
@app.post('/api/auth/login')
def login(body:Credentials,request:Request,response:Response,db=Depends(database)):
    key=request.client.host; queue=attempts[key]; time=now().timestamp()
    while queue and queue[0]<time-300: queue.popleft()
    if len(queue)>=10: raise HTTPException(429,'Too many attempts; retry in five minutes')
    queue.append(time); user=db.scalar(select(User).where(User.email==body.email.strip().lower()))
    try:
        if not user or not user.active: raise ValueError()
        ph.verify(user.password,body.password)
    except (VerificationError,ValueError): raise HTTPException(401,'Invalid credentials')
    token=secrets.token_urlsafe(48); db.add(Token(id=digest(token),user_id=user.id,expires=now()+timedelta(hours=8))); db.commit()
    response.set_cookie('session',token,httponly=True,samesite='strict',secure=os.getenv('COOKIE_SECURE','false')=='true',max_age=28800)
    db.add(Audit(id=uid(),actor=user.id,action='login',detail={})); db.commit()
    return serialize(user)
@app.get('/api/auth/me')
def me(user=Depends(current)): return serialize(user)
@app.post('/api/auth/logout')
def logout(request:Request,response:Response,user=Depends(current),db=Depends(database)):
    token=db.get(Token,digest(request.cookies.get('session','')))
    if token: db.delete(token); db.commit()
    response.delete_cookie('session'); return {'ok':True}
class CaseInput(BaseModel):
    title:str=Field(min_length=1,max_length=200)
    objective:str=Field(default='',max_length=10000)
    priority:str=Field(default='Normal',pattern='^(Low|Normal|High|Critical)$')
    status:str=Field(default='Open',pattern='^(Open|In review|Archived|Closed)$')
@app.get('/api/cases')
def cases(user=Depends(current),db=Depends(database)):
    query=select(Case).order_by(Case.created.desc())
    if user.role not in ('SUPER_ADMIN','FORENSIC_MANAGER'): query=query.where((Case.owner==user.id)|(Case.id.in_(select(CaseMember.case_id).where(CaseMember.user_id==user.id))))
    return [serialize(c) for c in db.scalars(query.limit(500))]
@app.post('/api/cases')
def create_case(body:CaseInput,user=Depends(current),db=Depends(database)):
    if user.role=='VIEWER': raise HTTPException(403,'Read-only role')
    case=Case(id=uid(),owner=user.id,**body.model_dump()); db.add(case); db.commit(); record(db,user,case.id,'case_created',{'title':case.title}); return serialize(case)
@app.patch('/api/cases/{case_id}')
def edit_case(case_id:str,body:CaseInput,user=Depends(current),db=Depends(database)):
    case=access(db,user,case_id,True)
    for k,v in body.model_dump().items(): setattr(case,k,v)
    db.commit(); record(db,user,case_id,'case_updated',body.model_dump()); return serialize(case)
@app.get('/api/cases/{case_id}/workspace')
def workspace(case_id:str,user=Depends(current),db=Depends(database)):
    case=access(db,user,case_id)
    images=list(db.scalars(select(Image).where(Image.case_id==case_id)))
    jobs=list(db.scalars(select(Job).where(Job.image_id.in_([i.id for i in images])).order_by(Job.created.desc()).limit(200)))
    records=list(db.scalars(select(Record).where(Record.case_id==case_id).order_by(Record.created.desc()).limit(1000)))
    from .artifacts import flatten, compare_processes
    timeline=[{'timestamp':r.created.isoformat(),'source':'application UTC','category':r.kind,'detail':r.detail} for r in records]
    for job in jobs:
        for row in flatten(job.result.get('rows',[])):
            for key,value in row.items():
                if key.lower() in ('createtime','exittime','created','lastwrite','lastwritetime') and value and str(value) not in ('N/A','-','NotApplicableValue'):
                    timeline.append({'timestamp':str(value),'source':job.plugin+':'+key+' (timezone as supplied by engine)','category':'artifact','detail':{k:v for k,v in row.items() if k!='__children'}})
    comparisons=[]
    for image in images:
        listed=next((j for j in jobs if j.image_id==image.id and j.plugin=='processes' and j.status=='completed'),None)
        scanned=next((j for j in jobs if j.image_id==image.id and j.plugin=='scan' and j.status=='completed'),None)
        if listed and scanned: comparisons.extend(compare_processes(listed.result.get('rows',[]),scanned.result.get('rows',[])))
    return {'case':serialize(case),'images':[serialize(i) for i in images],'jobs':[serialize(j) for j in jobs],'records':[serialize(r) for r in records],'timeline':timeline,'process_comparison':comparisons,'artifacts':[serialize(a) for a in db.scalars(select(Artifact).where(Artifact.case_id==case_id))]}
@app.post('/api/cases/{case_id}/images', openapi_extra={'requestBody': {'required': True, 'content': {
    'multipart/form-data': {'schema': {'type': 'object', 'required': ['file'],
    'properties': {'file': {'type': 'string', 'format': 'binary'}}}}}}})
async def upload(case_id:str,request:Request,user=Depends(current),db=Depends(database)):
    await run_in_threadpool(access,db,user,case_id,True)
    if request.headers.get('content-type','').split(';',1)[0].strip().lower()!='multipart/form-data':
        raise HTTPException(415,'Expected a multipart upload')
    limit=int(os.getenv('MAX_UPLOAD_MB','32768'))*1024*1024

    async def bounded_stream():
        received=0
        async for chunk in request.stream():
            received+=len(chunk)
            if received>limit+64*1024:
                raise HTTPException(413,'Upload limit exceeded')
            yield chunk

    try:
        form=await MultiPartParser(request.headers,bounded_stream(),max_files=1,max_fields=0).parse()
    except MultiPartException as exc:
        raise HTTPException(400,exc.message) from exc
    try:
        file=form.get('file')
        if not isinstance(file,UploadFile): raise HTTPException(422,'Image file required')
        return await run_in_threadpool(save_upload,case_id,file,user,db,limit)
    finally:
        await form.close()

def save_upload(case_id,file,user,db,limit):
    name=Path((file.filename or '').replace('\\','/')).name
    if Path(name).suffix.lower() not in ('.raw','.mem','.dmp','.vmem','.bin'): raise HTTPException(422,'Unsupported file extension')
    image_id=uid(); path=storage/image_id; size=0
    quota=int(os.getenv('STORAGE_QUOTA_MB','102400'))*1024*1024
    try:
        with path.open('xb') as out:
            while block:=file.file.read(1024*1024):
                size+=len(block)
                if size>limit: raise HTTPException(413,'Upload limit exceeded')
                if storage_usage()+len(block)>quota: raise HTTPException(413,'Evidence storage quota exceeded')
                out.write(block)
        if not size: raise HTTPException(422,'Empty image')
        sha,md5=hashes(path); image=Image(id=image_id,case_id=case_id,name=name,path=str(path),size=size,sha256=sha,md5=md5); db.add(image); db.commit()
    except Exception:
        path.unlink(missing_ok=True); raise
    record(db,user,case_id,'collection',{'image_id':image_id,'name':name,'sha256':sha,'size':size}); return serialize(image)
def image_access(db,user,image_id,write=False):
    image=db.get(Image,image_id)
    if not image: raise HTTPException(404,'Image not found')
    access(db,user,image.case_id,write); return image
@app.post('/api/images/{image_id}/verify')
def verify(image_id:str,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id); sha,_=hashes(image.path); valid=secrets.compare_digest(sha,image.sha256)
    record(db,user,image.case_id,'integrity_check',{'image_id':image_id,'valid':valid,'sha256':sha}); return {'valid':valid,'sha256':sha}
@app.get('/api/images/{image_id}/hex')
def hex_view(image_id:str,offset:int=0,length:int=256,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id)
    if offset<0 or offset>image.size or not 1<=length<=4096: raise HTTPException(422,'Invalid byte range')
    with open(image.path,'rb') as f: f.seek(offset); data=f.read(length)
    record(db,user,image.case_id,'access',{'image_id':image_id,'offset':offset,'length':len(data)})
    return {'offset':offset,'hex':data.hex(),'ascii':''.join(chr(b) if 32<=b<127 else '.' for b in data),'size':image.size}
@app.get('/api/images/{image_id}/signature')
def signature(image_id:str,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id)
    with open(image.path,'rb') as f: header=f.read(1024*1024)
    result={'signature':header[:16].hex(),'pe':None,'scope':'First 1 MiB only; no binary execution or whole-image PE carving'}
    if header.startswith(b'MZ'):
        import pefile
        try:
            pe=pefile.PE(data=header,fast_load=True)
            result['pe']={'machine':pe.FILE_HEADER.Machine,'sections':[{'name':s.Name.rstrip(b'\x00').decode(errors='replace'),'virtual_address':s.VirtualAddress,'virtual_size':s.Misc_VirtualSize,'characteristics':hex(s.Characteristics)} for s in pe.sections],'timestamp_raw':pe.FILE_HEADER.TimeDateStamp,'entry_point':pe.OPTIONAL_HEADER.AddressOfEntryPoint}
            pe.close()
        except pefile.PEFormatError as exc: result['error']=str(exc)
    record(db,user,image.case_id,'signature_inspection',{'image_id':image_id}); return result
@app.get('/api/images/{image_id}/search')
def byte_search(image_id:str,query:str,offset:int=0,hexadecimal:bool=False,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id)
    try: needle=bytes.fromhex(query) if hexadecimal else query.encode('utf-8')
    except ValueError: raise HTTPException(422,'Invalid hexadecimal search')
    if not 1<=len(needle)<=256 or not 0<=offset<=image.size: raise HTTPException(422,'Invalid search range or query')
    # Search at most 64 MiB per request, preserving boundary overlap.
    end=min(image.size,offset+64*1024*1024); position=offset; tail=b''; found=None
    with open(image.path,'rb') as f:
        f.seek(offset)
        while position<end:
            block=f.read(min(1024*1024,end-position)); data=tail+block; index=data.find(needle)
            if index>=0: found=position-len(tail)+index; break
            position+=len(block); tail=data[-(len(needle)-1):] if len(needle)>1 else b''
    record(db,user,image.case_id,'byte_search',{'image_id':image_id,'offset':offset,'end':end})
    return {'found_offset':found,'next_offset':max(offset,end-len(needle)+1) if end<image.size else None,'searched_end':end}
@app.get('/api/images/{image_id}/download')
def download(image_id:str,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id); record(db,user,image.case_id,'export',{'image_id':image_id}); return FileResponse(image.path,filename=image.name,media_type='application/octet-stream')
class AnalysisInput(BaseModel):
    plugin:str
    rules:str=Field(default=STARTER,max_length=100000)
    artifact_id:str|None=None
    registry_key:str=Field(default='Microsoft\\Windows\\CurrentVersion\\Run',max_length=1024)
@app.get('/api/capabilities')
def engines(user=Depends(current)):
    import importlib.metadata
    versions={}
    for name in ('volatility3','yara-python','pefile'):
        try: versions[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError: versions[name]='unavailable'
    return {'plugins':capabilities(),'versions':versions,'starter_rule':STARTER}
@app.post('/api/images/{image_id}/jobs')
def analyze(image_id:str,body:AnalysisInput,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id,True)
    if body.plugin not in {*PLUGINS,'iocs','strings','yara'}: raise HTTPException(422,'Plugin not allowlisted')
    if body.artifact_id:
        artifact=db.get(Artifact,body.artifact_id)
        if not artifact or artifact.image_id!=image_id: raise HTTPException(404,'Artifact not found for this image')
        if body.plugin not in ('iocs','strings','yara'): raise HTTPException(422,'Only static scanners support extracted artifacts')
    if body.plugin=='yara':
        import yara
        try: yara.compile(source=body.rules)
        except yara.Error as exc: raise HTTPException(422,str(exc))
    active=list(db.scalars(select(Job).where(Job.status.in_(['queued','running']))))
    if len(active)>=8: raise HTTPException(429,'Analysis queue is full')
    job=Job(id=uid(),image_id=image_id,plugin=body.plugin); db.add(job); db.commit(); record(db,user,image.case_id,'analysis',{'job_id':job.id,'plugin':body.plugin})
    if os.getenv('JOB_BACKEND')=='redis':
        from redis import Redis
        from rq import Queue
        Queue(connection=Redis.from_url(os.getenv('REDIS_URL','redis://localhost:6379/0'))).enqueue(run_job,job.id,body.rules,{'artifact_id':body.artifact_id,'registry_key':body.registry_key},job_timeout=900)
    else: pool.submit(run_job,job.id,body.rules,{'artifact_id':body.artifact_id,'registry_key':body.registry_key})
    return serialize(job)
@app.post('/api/jobs/{job_id}/cancel')
def cancel(job_id:str,user=Depends(current),db=Depends(database)):
    job=db.get(Job,job_id)
    if not job: raise HTTPException(404,'Job not found')
    image=image_access(db,user,job.image_id,True)
    if job.status not in ('queued','running'): raise HTTPException(409,'Job already finished')
    job.status='cancelled'; db.commit(); record(db,user,image.case_id,'analysis_cancelled',{'job_id':job_id}); return serialize(job)
class Note(BaseModel):
    description:str=Field(min_length=1,max_length=10000)
    image_id:str
@app.post('/api/cases/{case_id}/evidence')
def collect(case_id:str,body:Note,user=Depends(current),db=Depends(database)):
    access(db,user,case_id,True); image=image_access(db,user,body.image_id,True)
    if image.case_id!=case_id: raise HTTPException(422,'Image belongs to another case')
    detail={**body.model_dump(),'evidence_id':uid(),'sha256':image.sha256,'source':image.name}
    record(db,user,case_id,'evidence',detail); return detail
@app.get('/api/cases/{case_id}/report')
def report(case_id:str,format:str='pdf',report_type:str='memory',user=Depends(current),db=Depends(database)):
    data=workspace(case_id,user,db)
    types={'memory':('Memory Forensics Investigation Report',None),'process':('Process Analysis Report',['processes','scan','tree','cmdline','environment','handles']),'network':('Network Artifact Report',['network']),'malware':('Malware Artifact Analysis Report',['malfind']),'yara':('YARA Scan Report',['yara']),'ioc':('IOC Extraction Report',['iocs','strings']),'evidence':('Evidence Integrity Report',[]),'custody':('Chain of Custody Report',[])}
    if report_type not in types: raise HTTPException(422,'Unsupported report type')
    report_title,plugins=types[report_type]
    if plugins is not None: data['jobs']=[j for j in data['jobs'] if j['plugin'] in plugins]
    data['report_type']=report_title
    if format not in ('json','csv','pdf'): raise HTTPException(422,'Unsupported report format')
    record(db,user,case_id,'report_export',{'format':format,'report_type':report_type})
    if format=='json': content=json.dumps(data,default=str,indent=2).encode(); mime='application/json'
    elif format=='csv':
        output=io.StringIO(); writer=csv.writer(output); writer.writerow(['timestamp_utc_or_source','type','source_id','detail'])
        def safe(value):
            value=str(value)
            return "'"+value if value.startswith(('=','+','-','@','\t','\r')) else value
        for r in data['records']: writer.writerow([safe(r['created']),r['kind'],r['actor'],safe(json.dumps(r['detail']))])
        for j in data['jobs']:
            for row in j['result'].get('rows',[]):writer.writerow([safe(j['created']),j['plugin'],j['id'],safe(json.dumps(row))])
        content=output.getvalue().encode(); mime='text/csv'
    else:
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak
        from reportlab.lib.styles import getSampleStyleSheet
        from xml.sax.saxutils import escape
        from reportlab.lib import colors
        from reportlab.graphics.shapes import Drawing, Rect, String
        output=io.BytesIO(); styles=getSampleStyleSheet(); story=[]
        for style in ('Title','Heading1','Heading2'): styles[style].textColor=colors.HexColor('#BE123C')
        styles['BodyText'].leading=15
        def p(text,style='BodyText'): story.append(Paragraph(escape(str(text)),styles[style])); story.append(Spacer(1,10))
        p('BAKARCIPHER MEMORYSCOPE','Title'); p('Capture. Analyze. Reveal.','Heading2'); story.append(Spacer(1,80)); p(report_title,'Heading1'); p(data['case']['title']); p('Case ID: '+case_id); p('Generated '+now().isoformat()); p('Investigator: '+user.email); p('Restricted investigation material'); story.append(PageBreak())
        p('Case and methodology','Heading1'); p(data['case']['objective']); p('Read-only memory analysis. Integrity uses SHA-256 and MD5. Volatility and YARA results are indicators requiring investigator review. All application timestamps are UTC; plugin timestamps retain their source values.'); p('Evidence integrity','Heading1')
        for image in data['images']: p(image['name']); p('SHA-256: '+image['sha256']); p('MD5: '+image['md5'])
        for artifact in data['artifacts']: p('Extracted artifact: '+artifact['id']); p(artifact['description']); p('Source offset: '+str(artifact['offset'])+'; SHA-256: '+artifact['sha256'])
        p('Executive summary','Heading1'); p(f"{len(data['images'])} original images; {len(data['jobs'])} analysis jobs; {sum(j['status']=='completed' for j in data['jobs'])} completed. No automated malware verdict is assigned.")
        chart=Drawing(440,80); total=max(1,len(data['jobs']))
        for index,(state,color) in enumerate([('completed','#22C55E'),('failed','#EF4444'),('running','#60A5FA')]):
            count=sum(j['status']==state for j in data['jobs']); y=60-index*23
            chart.add(String(0,y,state,fontSize=9)); chart.add(Rect(75,y-2,280*count/total,12,fillColor=colors.HexColor(color),strokeColor=None));chart.add(String(370,y,str(count),fontSize=9))
        story.append(chart)
        p('Tools and versions','Heading1'); p(json.dumps(engines(user)['versions']))
        p('Analysis findings','Heading1'); p('PDF result excerpts are limited to 30,000 characters per job. Export JSON for full stored results.')
        for job in data['jobs']:
            p(job['plugin']+' — '+job['status'],'Heading2'); p(job['log'][:3000]); p(json.dumps(job['result'],default=str)[:30000])
        p('Chain of custody','Heading1')
        for r in data['records']: p(str(r['created'])+' '+r['kind']+' '+json.dumps(r['detail']))
        p('Limitations and conclusion','Heading1'); p('No automated malware verdict is asserted. Missing symbols and unsupported images can prevent extraction. This report does not establish certified compliance or legal admissibility. Review original artifacts and validate findings independently.')
        def footer(canvas,doc): canvas.drawString(40,25,f'MemoryScope | UTC | Page {doc.page}')
        SimpleDocTemplate(output).build(story,onFirstPage=footer,onLaterPages=footer); content=output.getvalue(); mime='application/pdf'
    return StreamingResponse(io.BytesIO(content),media_type=mime,headers={'Content-Disposition':f'attachment; filename="memoryscope-{case_id}.{format}"'})
@app.get('/api/users')
def users(user=Depends(current),db=Depends(database)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Administrator required')
    return [serialize(u) for u in db.scalars(select(User))]
class UserEdit(BaseModel):
    role:str=Field(pattern='^(SUPER_ADMIN|FORENSIC_MANAGER|INVESTIGATOR|VIEWER)$')
    active:bool
@app.patch('/api/users/{user_id}')
def user_edit(user_id:str,body:UserEdit,user=Depends(current),db=Depends(database)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Administrator required')
    target=db.get(User,user_id)
    if not target: raise HTTPException(404,'User not found')
    if target.id==user.id: raise HTTPException(409,'Cannot change your own access')
    target.role=body.role; target.active=body.active
    for token in db.scalars(select(Token).where(Token.user_id==user_id)): db.delete(token)
    db.add(Audit(id=uid(),actor=user.id,action='user_access_updated',detail={'user_id':user_id,**body.model_dump()})); db.commit(); return serialize(target)

class StaffInput(Credentials):
    role:str=Field(default='INVESTIGATOR',pattern='^(SUPER_ADMIN|FORENSIC_MANAGER|INVESTIGATOR|VIEWER)$')
@app.post('/api/users')
def staff_create(body:StaffInput,user=Depends(current),db=Depends(database)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Administrator required')
    if '@' not in body.email: raise HTTPException(422,'Valid email required')
    if db.scalar(select(User).where(User.email==body.email.strip().lower())): raise HTTPException(409,'Email already registered')
    target=User(id=uid(),email=body.email.strip().lower(),password=ph.hash(body.password),role=body.role); db.add(target)
    db.add(Audit(id=uid(),actor=user.id,action='staff_created',detail={'email':target.email,'role':target.role})); db.commit(); return serialize(target)
@app.get('/api/audit')
def audit_list(offset:int=0,limit:int=100,user=Depends(current),db=Depends(database)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Administrator required')
    if offset<0 or not 1<=limit<=1000: raise HTTPException(422,'Invalid page')
    return [serialize(r) for r in db.scalars(select(Audit).order_by(Audit.created.desc()).offset(offset).limit(limit))]
@app.get('/api/health')
def health(user=Depends(current),db=Depends(database)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Administrator required')
    from sqlalchemy import text,func
    import shutil
    db.execute(text('SELECT 1')); disk=shutil.disk_usage(storage)
    checks={'database':'connected','worker_backend':os.getenv('JOB_BACKEND','local'),'free_storage_bytes':disk.free,'active_jobs':db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(['queued','running']))),'environment':os.getenv('APP_ENV','development')}
    if os.getenv('JOB_BACKEND')=='redis':
        from redis import Redis
        try: checks['redis']='connected' if Redis.from_url(os.getenv('REDIS_URL','redis://localhost:6379/0'),socket_connect_timeout=2).ping() else 'unavailable'
        except Exception: checks['redis']='unavailable'
    return checks
@app.post('/api/cases/{case_id}/exports')
def table_export(case_id:str,body:dict,user=Depends(current),db=Depends(database)):
    access(db,user,case_id); record(db,user,case_id,'table_export',{'format':str(body.get('format',''))[:20],'record_count':int(body.get('count',0))}); return {'ok':True}

class ExtractInput(BaseModel):
    offset:int=Field(ge=0)
    length:int=Field(ge=1,le=16*1024*1024)
    description:str=Field(min_length=1,max_length=2000)
@app.post('/api/images/{image_id}/extract')
def extract(image_id:str,body:ExtractInput,user=Depends(current),db=Depends(database)):
    image=image_access(db,user,image_id,True)
    if body.offset+body.length>image.size: raise HTTPException(422,'Range exceeds original image')
    if storage_usage()+body.length>int(os.getenv('STORAGE_QUOTA_MB','102400'))*1024*1024: raise HTTPException(413,'Evidence storage quota exceeded')
    artifact_id=uid(); directory=storage.parent/'artifacts'; directory.mkdir(exist_ok=True); path=directory/artifact_id
    try:
        with open(image.path,'rb') as source,path.open('xb') as out:
            source.seek(body.offset); remaining=body.length
            while remaining:
                block=source.read(min(1024*1024,remaining))
                if not block: raise HTTPException(409,'Source changed during extraction')
                out.write(block); remaining-=len(block)
        sha,_=hashes(path); artifact=Artifact(id=artifact_id,image_id=image_id,case_id=image.case_id,description=body.description,path=str(path),offset=body.offset,size=body.length,sha256=sha); db.add(artifact); db.commit()
    except Exception: path.unlink(missing_ok=True); raise
    record(db,user,image.case_id,'artifact_collection',{'artifact_id':artifact.id,'image_id':image.id,'offset':body.offset,'size':body.length,'sha256':sha}); return serialize(artifact)
def artifact_access(db,user,artifact_id):
    artifact=db.get(Artifact,artifact_id)
    if not artifact: raise HTTPException(404,'Artifact not found')
    access(db,user,artifact.case_id); return artifact
@app.get('/api/artifacts/{artifact_id}/download')
def artifact_download(artifact_id:str,user=Depends(current),db=Depends(database)):
    artifact=artifact_access(db,user,artifact_id); record(db,user,artifact.case_id,'artifact_export',{'artifact_id':artifact.id}); return FileResponse(artifact.path,filename=artifact.id+'.bin',media_type='application/octet-stream')
@app.post('/api/artifacts/{artifact_id}/verify')
def artifact_verify(artifact_id:str,user=Depends(current),db=Depends(database)):
    artifact=artifact_access(db,user,artifact_id); sha,_=hashes(artifact.path); valid=secrets.compare_digest(sha,artifact.sha256); record(db,user,artifact.case_id,'artifact_integrity_check',{'artifact_id':artifact.id,'valid':valid}); return {'valid':valid,'sha256':sha}

class EmailInput(BaseModel):
    email:str=Field(max_length=254)
@app.post('/api/auth/forgot')
def forgot(body:EmailInput,request:Request,db=Depends(database)):
    key='reset:'+request.client.host; queue=attempts[key]; time=now().timestamp()
    while queue and queue[0]<time-300: queue.popleft()
    if len(queue)>=5: raise HTTPException(429,'Too many reset requests')
    queue.append(time)
    user=db.scalar(select(User).where(User.email==body.email.strip().lower(),User.active==True))
    if user:
        token=secrets.token_urlsafe(48); db.add(ResetToken(id=digest(token),user_id=user.id,expires=now()+timedelta(minutes=20))); db.commit()
        url=os.getenv('PUBLIC_URL','http://localhost:8000')+'/reset?token='+token
        if os.getenv('SMTP_HOST'):
            import smtplib
            from email.message import EmailMessage
            message=EmailMessage(); message['From']=os.getenv('SMTP_FROM','memoryscope@localhost'); message['To']=user.email; message['Subject']='MemoryScope password reset'; message.set_content('Reset your password within 20 minutes: '+url)
            with smtplib.SMTP(os.environ['SMTP_HOST'],int(os.getenv('SMTP_PORT','587')),timeout=15) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                if os.getenv('SMTP_USER'): smtp.login(os.environ['SMTP_USER'],os.environ['SMTP_PASSWORD'])
                smtp.send_message(message)
        elif os.getenv('APP_ENV','development')=='development':
            outbox=storage.parent/'outbox'; outbox.mkdir(exist_ok=True); (outbox/(uid()+'.txt')).write_text('To: '+user.email+'\n'+url)
    return {'message':'If an active account exists, reset instructions have been sent. Development deliveries are stored in data/outbox.'}
class ResetInput(BaseModel):
    token:str=Field(max_length=256)
    password:str=Field(min_length=12,max_length=256)
@app.post('/api/auth/reset')
def reset(body:ResetInput,db=Depends(database)):
    token=db.get(ResetToken,digest(body.token))
    if not token or token.expires.replace(tzinfo=timezone.utc)<now(): raise HTTPException(400,'Invalid or expired reset token')
    user=db.get(User,token.user_id); user.password=ph.hash(body.password)
    for session in db.scalars(select(Token).where(Token.user_id==user.id)): db.delete(session)
    for reset in db.scalars(select(ResetToken).where(ResetToken.user_id==user.id)): db.delete(reset)
    db.commit(); return {'message':'Password changed; all sessions revoked'}
class Assignment(BaseModel):
    user_id:str
@app.post('/api/cases/{case_id}/assignments')
def assign(case_id:str,body:Assignment,user=Depends(current),db=Depends(database)):
    case=access(db,user,case_id,True)
    if case.owner!=user.id and user.role not in ('SUPER_ADMIN','FORENSIC_MANAGER'): raise HTTPException(403,'Case manager required')
    target=db.get(User,body.user_id)
    if not target or not target.active: raise HTTPException(404,'Active user not found')
    if not db.get(CaseMember,(case_id,target.id)): db.add(CaseMember(case_id=case_id,user_id=target.id)); db.commit()
    record(db,user,case_id,'assignment',{'user_id':target.id}); return {'ok':True}
@app.delete('/api/cases/{case_id}/assignments/{user_id}')
def unassign(case_id:str,user_id:str,user=Depends(current),db=Depends(database)):
    case=access(db,user,case_id,True)
    if case.owner!=user.id and user.role not in ('SUPER_ADMIN','FORENSIC_MANAGER'): raise HTTPException(403,'Case manager required')
    member=db.get(CaseMember,(case_id,user_id))
    if member: db.delete(member); db.commit()
    record(db,user,case_id,'assignment_removed',{'user_id':user_id}); return {'ok':True}
class CustodyInput(BaseModel):
    image_id:str
    recipient:str=Field(min_length=1,max_length=200)
    purpose:str=Field(min_length=1,max_length=2000)
@app.post('/api/cases/{case_id}/custody')
def transfer(case_id:str,body:CustodyInput,user=Depends(current),db=Depends(database)):
    access(db,user,case_id,True); image=image_access(db,user,body.image_id,True)
    if image.case_id!=case_id: raise HTTPException(422,'Image belongs to another case')
    record(db,user,case_id,'custody_transfer',body.model_dump()); return {'ok':True}
class RuleInput(BaseModel):
    name:str=Field(min_length=1,max_length=200)
    source:str=Field(min_length=1,max_length=100000)
@app.get('/api/rules')
def rules_list(user=Depends(current),db=Depends(database)):
    return [serialize(r) for r in db.scalars(select(Rule).where(Rule.owner==user.id))]
@app.post('/api/rules')
def rule_create(body:RuleInput,user=Depends(current),db=Depends(database)):
    if user.role=='VIEWER': raise HTTPException(403,'Read-only role')
    import yara
    try: yara.compile(source=body.source)
    except yara.Error as exc: raise HTTPException(422,str(exc))
    rule=Rule(id=uid(),owner=user.id,**body.model_dump()); db.add(rule); db.commit(); return serialize(rule)
@app.delete('/api/rules/{rule_id}')
def rule_delete(rule_id:str,user=Depends(current),db=Depends(database)):
    rule=db.get(Rule,rule_id)
    if not rule or rule.owner!=user.id: raise HTTPException(404,'Rule not found')
    db.delete(rule); db.commit(); return {'ok':True}
@app.get('/api/jobs/{job_id}/events')
async def job_events(job_id:str,user=Depends(current),db=Depends(database)):
    import asyncio
    job=db.get(Job,job_id)
    if not job: raise HTTPException(404,'Job not found')
    image_access(db,user,job.image_id)
    async def events():
        for _ in range(700):
            with Session() as streamdb:
                streaming_user=streamdb.get(User,user.id)
                if not streaming_user or not streaming_user.active: break
                current_job=streamdb.get(Job,job_id)
                image=streamdb.get(Image,current_job.image_id)
                try: access(streamdb,streaming_user,image.case_id)
                except HTTPException: break
                yield 'data: '+json.dumps({'status':current_job.status,'log':current_job.log})+'\n\n'
                if current_job.status not in ('queued','running'): break
            await asyncio.sleep(1)
    return StreamingResponse(events(),media_type='text/event-stream',headers={'Cache-Control':'no-cache'})

# API routes precede the SPA mount so frontend routing cannot shadow them.
if Path('frontend/dist').exists():
    from fastapi.staticfiles import StaticFiles
    app.mount('/assets',StaticFiles(directory='frontend/dist/assets'),name='assets')
    @app.get('/{path:path}',include_in_schema=False)
    def frontend(path:str):
        if path.startswith('api/'): raise HTTPException(404,'API endpoint not found')
        return FileResponse('frontend/dist/index.html')
