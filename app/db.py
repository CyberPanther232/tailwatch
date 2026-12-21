from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite does not keep time zones)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("provider", "subject"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(16))  # "local" | "oidc"
    subject: Mapped[str] = mapped_column(String(255))  # username (local) or OIDC "sub"
    name: Mapped[str] = mapped_column(String(255))
    email: Mapped[Optional[str]] = mapped_column(String(255))
    password_hash: Mapped[Optional[str]] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime)


class Recording(Base):
    """One SSH session = one .cast file written by tsrecorder."""

    __tablename__ = "recordings"

    id: Mapped[int] = mapped_column(primary_key=True)
    path: Mapped[str] = mapped_column(String(1024), unique=True)  # relative to recordings_dir
    connection_id: Mapped[Optional[str]] = mapped_column(String(255))
    started_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime)
    src_node: Mapped[Optional[str]] = mapped_column(String(255))
    src_user: Mapped[Optional[str]] = mapped_column(String(255))
    src_tags: Mapped[Optional[str]] = mapped_column(String(1024))
    dst_node_id: Mapped[Optional[str]] = mapped_column(String(255))
    ssh_user: Mapped[Optional[str]] = mapped_column(String(255))
    local_user: Mapped[Optional[str]] = mapped_column(String(255))
    command_count: Mapped[int] = mapped_column(Integer, default=0)
    parsed_bytes: Mapped[int] = mapped_column(Integer, default=0)

    commands: Mapped[List["Command"]] = relationship(back_populates="recording", order_by="Command.seq")


class Command(Base):
    __tablename__ = "commands"
    __table_args__ = (UniqueConstraint("recording_id", "seq"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    recording_id: Mapped[int] = mapped_column(ForeignKey("recordings.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    executed_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    offset: Mapped[float] = mapped_column()  # seconds into the session
    command: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(32))  # how it was extracted, see castparser
    forwarded_at: Mapped[Optional[datetime]] = mapped_column(DateTime, index=True)

    recording: Mapped[Recording] = relationship(back_populates="commands")


class Node(Base):
    """Display name of a tailnet node, keyed by its stable node ID."""

    __tablename__ = "nodes"

    node_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(255))
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    details: Mapped[Optional[str]] = mapped_column(Text)  # full device object from the API, as JSON


SessionLocal = sessionmaker(expire_on_commit=False)


def init_db(url: str) -> None:
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        db_file = url.split("///", 1)[-1]
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url, **kwargs)
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        columns = {column["name"] for column in inspect(conn).get_columns("nodes")}
        if "hostname" not in columns:
            conn.execute(text("ALTER TABLE nodes ADD COLUMN hostname VARCHAR(255)"))
            conn.execute(text("UPDATE nodes SET hostname = name"))
        if "details" not in columns:
            conn.execute(text("ALTER TABLE nodes ADD COLUMN details TEXT"))
    SessionLocal.configure(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
