from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from database import Base


class TargetDomain(Base):
    __tablename__ = "target_domains"

    id = Column(Integer, primary_key=True, index=True)
    domain_name = Column(String, unique=True, index=True, nullable=False)
    registrar = Column(String, nullable=True)
    creation_date = Column(String, nullable=True)
    expiration_date = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    subdomains = relationship("Subdomain", back_populates="domain", cascade="all, delete-orphan")


class Subdomain(Base):
    __tablename__ = "subdomains"

    id = Column(Integer, primary_key=True, index=True)
    subdomain_name = Column(String, unique=True, index=True, nullable=False)
    domain_id = Column(Integer, ForeignKey("target_domains.id"))

    domain = relationship("TargetDomain", back_populates="subdomains")
    services = relationship("ExposedService", back_populates="subdomain", cascade="all, delete-orphan")


class ExposedService(Base):
    __tablename__ = "exposed_services"

    id = Column(Integer, primary_key=True, index=True)
    subdomain_id = Column(Integer, ForeignKey("subdomains.id"))
    port = Column(Integer, nullable=False)
    protocol = Column(String, default="tcp")
    banner = Column(Text, nullable=True)

    subdomain = relationship("Subdomain", back_populates="services")