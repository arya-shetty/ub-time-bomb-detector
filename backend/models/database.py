"""Async SQLAlchemy persistence for scan history (SQLite + aiosqlite)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, DateTime, Integer, String, Text, select
from sqlalchemy.ext.asyncio import (AsyncSession, async_sessionmaker,
                                    create_async_engine)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from config import DB_URL


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    filename: Mapped[str] = mapped_column(String(255), default="source.c")
    language: Mapped[str] = mapped_column(String(8), default="c")
    source: Mapped[str] = mapped_column(Text, default="")
    bomb_count: Mapped[int] = mapped_column(Integer, default=0)
    top_severity: Mapped[str] = mapped_column(String(16), default="low")
    result_json: Mapped[dict] = mapped_column(JSON, default=dict)


engine = create_async_engine(DB_URL, echo=False)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


async def save_scan(filename: str, language: str, source: str, result: dict) -> int:
    bombs = result.get("bombs", [])
    top = min((b.get("severity", "low") for b in bombs),
              key=lambda s: _SEV_RANK.get(s, 9), default="low")
    async with SessionLocal() as session:
        scan = Scan(filename=filename, language=language, source=source,
                    bomb_count=len(bombs), top_severity=top, result_json=result)
        session.add(scan)
        await session.commit()
        await session.refresh(scan)
        return scan.id


async def list_scans(limit: int = 50) -> list[Scan]:
    async with SessionLocal() as session:
        rows = await session.execute(select(Scan).order_by(Scan.id.desc()).limit(limit))
        return list(rows.scalars())


async def get_scan(scan_id: int) -> Optional[Scan]:
    async with SessionLocal() as session:
        return await session.get(Scan, scan_id)
