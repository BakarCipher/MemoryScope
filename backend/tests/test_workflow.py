"""Real API/YARA/IOC/hash/report tests on synthetic bytes; no OS memory fixture."""
import os, secrets, tempfile, time
from pathlib import Path

Path('data/tests').mkdir(parents=True,exist_ok=True)
root=Path(tempfile.mkdtemp(prefix='memoryscope-test-',dir='data/tests')).resolve()
os.environ['DATABASE_URL']='sqlite:///'+str(root/'test.db')
os.environ['STORAGE_DIR']=str(root/'evidence')
os.environ['APP_ENV']='development'
os.environ['ANALYSIS_TIMEOUT']='30'
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.analysis import capabilities, extract_iocs
from backend.app.create_admin import create_admin
from backend.app.db import Base, engine
import pytest

HEADERS={'X-MemoryScope':'1'}
ADMIN={'email':'admin@example.test','password':secrets.token_urlsafe(24)}

@pytest.fixture(scope='module',autouse=True)
def provision_test_admin():
    Base.metadata.create_all(engine)
    create_admin(**ADMIN)

def test_upload_rejects_unauthorized_and_oversized_bodies(monkeypatch):
    with TestClient(app,headers=HEADERS) as client:
        assert client.post('/api/cases/missing/images',content=b'bad').status_code==401
        assert client.post('/api/auth/login',json=ADMIN).status_code==200
        case=client.post('/api/cases',json={'title':'Upload limits','objective':'Synthetic test'}).json()
        url=f"/api/cases/{case['id']}/images"
        assert client.post(url,data={'file':'invalid'}).status_code==415
        monkeypatch.setenv('MAX_UPLOAD_MB','1')
        assert client.post(url,files={'file':('test.bin',b'x'*(2*1024*1024))}).status_code==413

def test_core_workflow():
    with TestClient(app,headers=HEADERS) as client:
        assert client.get('/api/cases').status_code==401
        response=client.post('/api/auth/login',json=ADMIN)
        assert response.status_code==200,response.text
        assert response.json()['role']=='SUPER_ADMIN'
        case=client.post('/api/cases',json={'title':'Synthetic verification','objective':'Authorized harmless test'}).json()
        case_id=case['id']
        content=b'MEMORYSCOPE_BENIGN_TEST\x00 https://example.org/test admin@example.org 192.0.2.1\x00'
        image=client.post(f'/api/cases/{case_id}/images',files={'file':('benign.bin',content)}).json()
        image_id=image['id']
        artifact=client.post(f'/api/images/{image_id}/extract',json={'offset':0,'length':23,'description':'Harmless test marker bytes'}).json()
        assert client.get('/api/artifacts/'+artifact['id']+'/download').content==content[:23]
        assert client.post('/api/artifacts/'+artifact['id']+'/verify').json()['valid']
        assert client.post(f'/api/images/{image_id}/verify').json()['valid']
        assert client.get(f'/api/images/{image_id}/hex').json()['hex']==content.hex()
        assert client.get(f'/api/images/{image_id}/search',params={'query':'BENIGN_TEST'}).json()['found_offset']==12
        assert client.get(f'/api/images/{image_id}/search',params={'query':'4d454d','hexadecimal':True}).json()['found_offset']==0
        assert client.get(f'/api/images/{image_id}/search',params={'query':'missing'}).json()['found_offset'] is None
        assert client.get(f'/api/images/{image_id}/signature').json()['pe'] is None
        assert client.get(f'/api/images/{image_id}/download').content==content
        assert client.post(f'/api/images/{image_id}/jobs',json={'plugin':'not-allowed'}).status_code==422
        assert client.post(f'/api/images/{image_id}/jobs',json={'plugin':'yara','rules':'invalid'}).status_code==422
        for plugin in ('iocs','yara'):
            job=client.post(f'/api/images/{image_id}/jobs',json={'plugin':plugin}).json()
            for _ in range(100):
                jobs=client.get(f'/api/cases/{case_id}/workspace').json()['jobs']
                result=next(j for j in jobs if j['id']==job['id'])
                if result['status'] not in ('queued','running'): break
                time.sleep(.05)
            assert result['status']=='completed',result
            assert result['result']['rows']
        artifact_job=client.post(f'/api/images/{image_id}/jobs',json={'plugin':'yara','artifact_id':artifact['id']}).json()
        for _ in range(100):
            result=next(j for j in client.get(f'/api/cases/{case_id}/workspace').json()['jobs'] if j['id']==artifact_job['id'])
            if result['status'] not in ('queued','running'):break
            time.sleep(.05)
        assert result['status']=='completed' and result['result']['rows']
        assert result['result']['source_artifact_id']==artifact['id']
        assert client.post(f'/api/cases/{case_id}/evidence',json={'image_id':image_id,'description':'Synthetic original'}).status_code==200
        for format in ('pdf','json','csv'):
            report=client.get(f'/api/cases/{case_id}/report?format={format}')
            assert report.status_code==200,report.text
            assert len(report.content)>100
            if format=='pdf':
                assert report.content.startswith(b'%PDF')
                (root/'verification.pdf').write_bytes(report.content)
        records=client.get(f'/api/cases/{case_id}/workspace').json()['records']
        assert {'collection','integrity_check','analysis','evidence','export','report_export'}.issubset({r['kind'] for r in records})
        client.post('/api/auth/logout')
        assert client.get('/api/cases').status_code==401
        assert client.post('/api/auth/register',json={'email':'other@example.org','password':'StrongPassword123!'}).status_code==200
        client.post('/api/auth/login',json={'email':'other@example.org','password':'StrongPassword123!'})
        assert client.get(f'/api/cases/{case_id}/workspace').status_code==404
        assert client.get('/api/users').status_code==403
        assert client.get('/api/cases').json()==[]
    assert (root/'test.db').stat().st_size>0
    from backend.app.db import Session,Case
    from sqlalchemy import select
    with Session() as db: assert db.scalar(select(Case).where(Case.id==case_id)).title=='Synthetic verification'

def test_volatility_discovery():
    available=capabilities()
    assert available['processes']=='windows.pslist.PsList'
    assert available['network']=='windows.netscan.NetScan'

def test_stream_boundary():
    path=root/'boundary.bin'; path.write_bytes(b'\x00'*(1024*1024-8)+b'https://example.org/test\x00')
    rows=extract_iocs(path)['rows']
    assert any(r['value']=='https://example.org/test' and r['offset']==1024*1024-8 for r in rows)

def test_volatility_rejects_synthetic_bytes():
    from backend.app.db import Session, Image, Job, Case, User
    from backend.app.analysis import run_job
    from sqlalchemy import select
    with Session() as db:
        image=db.scalar(select(Image)); job=Job(id='volatility-rejection',image_id=image.id,plugin='info'); db.add(job); db.commit()
    run_job('volatility-rejection')
    with Session() as db:
        job=db.get(Job,'volatility-rejection')
        assert job.status=='failed'
        assert job.log

def test_password_recovery_and_rule_management():
    with TestClient(app,headers=HEADERS) as client:
        assert client.post('/api/auth/register',json={'email':'recovery@example.org','password':'InitialPassword123!'}).status_code==200
        assert client.post('/api/auth/forgot',json={'email':'recovery@example.org'}).status_code==200
        delivery=next((root/'outbox').glob('*.txt')).read_text()
        token=delivery.split('token=')[1]
        assert client.post('/api/auth/reset',json={'token':token,'password':'ChangedPassword123!'}).status_code==200
        assert client.post('/api/auth/reset',json={'token':token,'password':'ChangedPassword123!'}).status_code==400
        assert client.post('/api/auth/login',json={'email':'recovery@example.org','password':'ChangedPassword123!'}).status_code==200
        rule=client.post('/api/rules',json={'name':'Test','source':'rule test { condition: true }'}).json()
        assert any(r['id']==rule['id'] for r in client.get('/api/rules').json())
        assert client.delete('/api/rules/'+rule['id']).status_code==200

def test_conservative_artifact_enrichment():
    from backend.app.artifacts import enrich,compare_processes
    result=enrich('network',{'rows':[{'ForeignAddr':'192.0.2.1'}]})
    assert result['rows'][0]['ForeignAddrClassification']=='non-global/private/reserved'
    result=compare_processes([{'PID':4}],[{'PID':4},{'PID':12}])
    assert len(result)==1 and result[0]['verdict']=='requires investigation'
    assert enrich('malfind',{'rows':[{'PID':1}]})['findings'][0]['severity']=='warning'

def test_staff_assignments_viewer_and_exports():
    with TestClient(app,headers=HEADERS) as client:
        client.post('/api/auth/login',json=ADMIN)
        case=client.get('/api/cases').json()[0]; case_id=case['id']
        staff=client.post('/api/users',json={'email':'viewer@example.org','password':'ViewerPassword123!','role':'VIEWER'}).json()
        assert client.post(f'/api/cases/{case_id}/assignments',json={'user_id':staff['id']}).status_code==200
        assert client.get('/api/health').json()['database']=='connected'
        assert any(r['action']=='staff_created' for r in client.get('/api/audit').json())
        for report_type in ('process','network','malware','yara','ioc','evidence','custody'):
            assert client.get(f'/api/cases/{case_id}/report?format=json&report_type={report_type}').status_code==200
        client.post('/api/auth/logout')
        assert client.post('/api/auth/login',json={'email':'viewer@example.org','password':'ViewerPassword123!'}).status_code==200
        assert client.get(f'/api/cases/{case_id}/workspace').status_code==200
        assert client.post('/api/cases',json={'title':'Forbidden'}).status_code==403
        assert client.post(f'/api/cases/{case_id}/images',files={'file':('test.raw',b'bytes')}).status_code==403
        assert client.post(f'/api/cases/{case_id}/exports',json={'format':'csv','count':1}).status_code==200
        assert client.get('/api/audit').status_code==403
