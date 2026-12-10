import os
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine, String, Text, ForeignKey, DateTime, JSON, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

Path('data').mkdir(exist_ok=True)
engine = create_engine(os.getenv('DATABASE_URL', 'sqlite:///./data/memoryscope.db'), **({'connect_args': {'check_same_thread': False}} if os.getenv('DATABASE_URL', 'sqlite:').startswith('sqlite:') else {}))
if engine.dialect.name=='sqlite':
    @event.listens_for(engine,'connect')
    def sqlite_constraints(connection,_): connection.execute('PRAGMA foreign_keys=ON')
Session = sessionmaker(engine, expire_on_commit=False)
def now(): return datetime.now(timezone.utc)
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = 'users'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    email: Mapped[str] = mapped_column(String, unique=True, index=True)
    password: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String, default='INVESTIGATOR')
    active: Mapped[bool] = mapped_column(default=True)
class Token(Base):
    __tablename__ = 'sessions'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    expires: Mapped[datetime] = mapped_column(DateTime(timezone=True))
class Case(Base):
    __tablename__ = 'cases'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    owner: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    title: Mapped[str] = mapped_column(String)
    objective: Mapped[str] = mapped_column(Text, default='')
    status: Mapped[str] = mapped_column(String, default='Open')
    priority: Mapped[str] = mapped_column(String, default='Normal')
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class Image(Base):
    __tablename__ = 'images'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'), index=True)
    name: Mapped[str] = mapped_column(String)
    path: Mapped[str] = mapped_column(Text)
    size: Mapped[int]
    sha256: Mapped[str] = mapped_column(String)
    md5: Mapped[str] = mapped_column(String)
class Job(Base):
    __tablename__ = 'jobs'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    image_id: Mapped[str] = mapped_column(ForeignKey('images.id'), index=True)
    plugin: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default='queued')
    log: Mapped[str] = mapped_column(Text, default='')
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class Record(Base):
    __tablename__ = 'records'
    id: Mapped[str] = mapped_column(String, primary_key=True)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'), index=True)
    actor: Mapped[str] = mapped_column(ForeignKey('users.id'))
    kind: Mapped[str] = mapped_column(String, index=True)
    detail: Mapped[dict] = mapped_column(JSON)
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class CaseMember(Base):
    __tablename__ = 'case_members'
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'),primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'),primary_key=True)
class ResetToken(Base):
    __tablename__ = 'password_resets'
    id: Mapped[str] = mapped_column(String,primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    expires: Mapped[datetime] = mapped_column(DateTime(timezone=True))
class Rule(Base):
    __tablename__ = 'yara_rules'
    id: Mapped[str] = mapped_column(String,primary_key=True)
    owner: Mapped[str] = mapped_column(ForeignKey('users.id'),index=True)
    name: Mapped[str] = mapped_column(String)
    source: Mapped[str] = mapped_column(Text)
class Audit(Base):
    __tablename__='audit_logs'
    id: Mapped[str] = mapped_column(String,primary_key=True)
    actor: Mapped[str] = mapped_column(String,index=True)
    action: Mapped[str] = mapped_column(String,index=True)
    detail: Mapped[dict] = mapped_column(JSON)
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True),default=now)
class Artifact(Base):
    __tablename__='evidence_artifacts'
    id: Mapped[str] = mapped_column(String,primary_key=True)
    image_id: Mapped[str] = mapped_column(ForeignKey('images.id'),index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'),index=True)
    description: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    offset: Mapped[int]
    size: Mapped[int]
    sha256: Mapped[str] = mapped_column(String)
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True),default=now)
