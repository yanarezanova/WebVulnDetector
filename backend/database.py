"""Database connection and session management"""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from config import DATABASE_URL
from models import Base

# создаём engine
engine = create_engine(
    DATABASE_URL,
    echo=False,       # True — если захочешь видеть SQL в логах
    pool_pre_ping=True,
)

# фабрика сессий
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """Создаёт все таблицы в БД"""
    print("📊 Creating database tables...")
    Base.metadata.create_all(bind=engine)
    print("✓ Database initialized")


def get_db():
    """Dependency для FastAPI — выдаёт сессию БД"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
