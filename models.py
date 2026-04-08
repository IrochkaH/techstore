from sqlalchemy import Column, Integer, String, Float, ForeignKey, Text, Enum
from sqlalchemy.orm import relationship
from database import Base
import enum


# ── Роли пользователей ───────────────────────────────────────────────────────

class UserRole(str, enum.Enum):
    client = "client"
    admin  = "admin"


# ── Существующие модели ──────────────────────────────────────────────────────

class Category(Base):
    __tablename__ = "categories"

    id          = Column(Integer, primary_key=True, index=True)
    name        = Column(String, nullable=False, unique=True)
    description = Column(Text, nullable=True)

    products = relationship("Product", back_populates="category")


class Product(Base):
    __tablename__ = "products"

    id          = Column(Integer, primary_key=True, index=True)
    name        = Column(String, nullable=False)
    price       = Column(Float, nullable=False)
    stock       = Column(Integer, nullable=False, default=0)
    category_id = Column(Integer, ForeignKey("categories.id"), nullable=False)

    category   = relationship("Category", back_populates="products")
    cart_items = relationship("CartItem", back_populates="product")


# ── Новые модели: User и CartItem ────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"

    id       = Column(Integer, primary_key=True, index=True)
    email    = Column(String, nullable=False, unique=True, index=True)
    username = Column(String, nullable=False, unique=True, index=True)
    # Хранится ТОЛЬКО хеш пароля (bcrypt), никогда plain-text!
    hashed_password = Column(String, nullable=False)
    role     = Column(Enum(UserRole), nullable=False, default=UserRole.client)

    cart_items = relationship("CartItem", back_populates="user", cascade="all, delete-orphan")


class CartItem(Base):
    """Связь «Многие ко многим» между User и Product + количество."""
    __tablename__ = "cart_items"

    id         = Column(Integer, primary_key=True, index=True)
    user_id    = Column(Integer, ForeignKey("users.id"), nullable=False)
    product_id = Column(Integer, ForeignKey("products.id"), nullable=False)
    quantity   = Column(Integer, nullable=False, default=1)

    user    = relationship("User", back_populates="cart_items")
    product = relationship("Product", back_populates="cart_items")
