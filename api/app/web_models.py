from datetime import datetime
from uuid import uuid4

from sqlalchemy import Column, DateTime, Integer, String, Text

from .db import Base


class WebCapture(Base):
    __tablename__ = "web_captures"

    id = Column(String, primary_key=True, default=lambda: uuid4().hex)
    url = Column(String, nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    file_count = Column(Integer, nullable=False)
    files_json = Column(Text, nullable=False)
    notes_json = Column(Text, nullable=False)
    runtime_json = Column(Text, nullable=True)
