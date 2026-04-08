from fastapi import FastAPI, Depends, HTTPException, Query, Request, Form, status
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session
from typing import List, Optional
from fastapi.templating import Jinja2Templates

import models
import schemas
from database import engine, get_db
from auth import (
    hash_password, verify_password,
    create_access_token,
    get_current_user, require_admin,
)

# ── Cookie-based role helper (для GUI-роутов) ────────────────────────────────
from jose import jwt, JWTError
import os as _os

def _role_from_cookie(request: Request) -> str:
    """Читает JWT из cookie и возвращает роль. Если нет/невалиден — 'guest'."""
    token = request.cookies.get("access_token")
    if not token:
        return "guest"
    try:
        SECRET_KEY = _os.getenv("SECRET_KEY", "ЗАМЕНИ_НА_СЛУЧАЙНУЮ_СТРОКУ_В_ПРОДЕ")
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload.get("role", "guest")
    except JWTError:
        return "guest"

def _require_admin_cookie(request: Request):
    if _role_from_cookie(request) != "admin":
        raise HTTPException(status_code=403, detail="Доступ запрещён: требуется роль Admin")

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="TechStore API",
    description="REST API интернет-магазина TechStore с авторизацией и корзиной",
    version="2.0.0",
)

templates = Jinja2Templates(directory="templates")

# ════════════════════════════════════════════════════════════════════════════
#  GUI (HTML-интерфейс) — без изменений
# ════════════════════════════════════════════════════════════════════════════

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index(request: Request, db: Session = Depends(get_db)):
    products   = db.query(models.Product).all()
    categories = db.query(models.Category).all()
    is_admin = _role_from_cookie(request) == "admin"
    return templates.TemplateResponse("index.html", {
        "request": request,
        "products": products,
        "categories": categories,
        "is_admin": is_admin,
    })

@app.post("/gui/categories/add", include_in_schema=False)
def gui_add_category(
    request: Request,
    name: str = Form(...), description: str = Form(None),
    db: Session = Depends(get_db),
):
    _require_admin_cookie(request)
    db.add(models.Category(name=name, description=description))
    db.commit()
    return RedirectResponse(url="/", status_code=303)

@app.post("/gui/products/add", include_in_schema=False)
def gui_add_product(
    request: Request,
    name: str = Form(...), price: float = Form(...),
    stock: int = Form(...), category_id: int = Form(...),
    db: Session = Depends(get_db),
):
    _require_admin_cookie(request)
    db.add(models.Product(name=name, price=price, stock=stock, category_id=category_id))
    db.commit()
    return RedirectResponse(url="/", status_code=303)

@app.post("/gui/products/delete/{product_id}", include_in_schema=False)
def gui_delete_product(request: Request, product_id: int, db: Session = Depends(get_db)):
    _require_admin_cookie(request)
    p = db.query(models.Product).filter(models.Product.id == product_id).first()
    if p:
        db.delete(p)
        db.commit()
    return RedirectResponse(url="/", status_code=303)


# ════════════════════════════════════════════════════════════════════════════
#  Auth — регистрация, логин, профиль
# ════════════════════════════════════════════════════════════════════════════

@app.post(
    "/auth/register",
    response_model=schemas.UserResponse,
    status_code=201,
    tags=["Auth"],
    summary="Регистрация нового пользователя",
)
def register(payload: schemas.RegisterRequest, db: Session = Depends(get_db)):
    """
    Создаёт нового пользователя.  
    Пароль **никогда** не сохраняется в открытом виде — только bcrypt-хеш.
    """
    if db.query(models.User).filter(models.User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email уже зарегистрирован")
    if db.query(models.User).filter(models.User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username уже занят")

    user = models.User(
        email=payload.email,
        username=payload.username,
        hashed_password=hash_password(payload.password),  # ← хешируем!
        role=models.UserRole.client,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post(
    "/auth/login",
    response_model=schemas.TokenResponse,
    tags=["Auth"],
    summary="Вход — получение JWT-токена",
)
def login(payload: schemas.LoginRequest, db: Session = Depends(get_db)):
    """
    Проверяет email + пароль.  
    При успехе возвращает **JWT access_token** (срок: 24 ч).
    """
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный email или пароль",
        )
    token = create_access_token({"sub": str(user.id), "role": user.role})
    response = JSONResponse({"access_token": token, "token_type": "bearer"})
    response.set_cookie(
        key="access_token", value=token,
        httponly=True, samesite="lax", max_age=60*60*24
    )
    return response


@app.get(
    "/auth/me",
    response_model=schemas.UserResponse,
    tags=["Auth"],
    summary="Профиль текущего пользователя",
)
def get_me(current_user: models.User = Depends(get_current_user)):
    """
    Возвращает данные авторизованного пользователя.  
    Требует заголовок: `Authorization: Bearer <token>`
    """
    return current_user


@app.post("/auth/logout", tags=["Auth"], include_in_schema=False)
def logout():
    """Очищает cookie с токеном."""
    response = JSONResponse({"detail": "Вышли из системы"})
    response.delete_cookie("access_token")
    return response


# ════════════════════════════════════════════════════════════════════════════
#  Categories
# ════════════════════════════════════════════════════════════════════════════

@app.post("/categories", response_model=schemas.CategoryResponse, status_code=201, tags=["Categories"])
def create_category(category: schemas.CategoryCreate, db: Session = Depends(get_db)):
    """Создать новую категорию"""
    if db.query(models.Category).filter(models.Category.name == category.name).first():
        raise HTTPException(status_code=400, detail={"error": "Категория с таким названием уже существует"})
    db_cat = models.Category(**category.model_dump())
    db.add(db_cat)
    db.commit()
    db.refresh(db_cat)
    return db_cat


@app.get("/categories", response_model=List[schemas.CategoryResponse], tags=["Categories"])
def get_categories(db: Session = Depends(get_db)):
    """Получить все категории"""
    return db.query(models.Category).all()


# ════════════════════════════════════════════════════════════════════════════
#  Products — GET открыт для всех, POST/PATCH/DELETE только Админу
# ════════════════════════════════════════════════════════════════════════════

@app.get("/products", response_model=List[schemas.ProductResponse], tags=["Products"])
def get_products(
    category: Optional[int] = Query(None, description="Фильтр по ID категории"),
    db: Session = Depends(get_db),
):
    """Получить все товары — доступно всем."""
    q = db.query(models.Product)
    if category is not None:
        q = q.filter(models.Product.category_id == category)
    return q.all()


@app.post(
    "/products",
    response_model=schemas.ProductResponse,
    status_code=201,
    tags=["Products"],
    dependencies=[Depends(require_admin)],   # ← только Admin
)
def create_product(product: schemas.ProductCreate, db: Session = Depends(get_db)):
    """Добавить товар — **только Admin**."""
    cat = db.query(models.Category).filter(models.Category.id == product.category_id).first()
    if not cat:
        raise HTTPException(status_code=404, detail={"error": "Категория не найдена"})
    db_product = models.Product(**product.model_dump())
    db.add(db_product)
    db.commit()
    db.refresh(db_product)
    return db_product


@app.patch(
    "/products/{product_id}",
    response_model=schemas.ProductResponse,
    tags=["Products"],
    dependencies=[Depends(require_admin)],   # ← только Admin
)
def patch_product(product_id: int, data: schemas.ProductPatch, db: Session = Depends(get_db)):
    """Обновить цену/количество товара — **только Admin**."""
    db_product = db.query(models.Product).filter(models.Product.id == product_id).first()
    if not db_product:
        raise HTTPException(status_code=404, detail={"error": "Товар не найден", "id": product_id})
    for key, value in data.model_dump(exclude_unset=True).items():
        setattr(db_product, key, value)
    db.commit()
    db.refresh(db_product)
    return db_product


@app.delete(
    "/products/{product_id}",
    status_code=204,
    tags=["Products"],
    dependencies=[Depends(require_admin)],   # ← только Admin
)
def delete_product(product_id: int, db: Session = Depends(get_db)):
    """Удалить товар — **только Admin**. Обычный пользователь получит 403."""
    db_product = db.query(models.Product).filter(models.Product.id == product_id).first()
    if not db_product:
        raise HTTPException(status_code=404, detail={"error": "Товар не найден", "id": product_id})
    db.delete(db_product)
    db.commit()


# ════════════════════════════════════════════════════════════════════════════
#  Cart — корзина авторизованного пользователя
# ════════════════════════════════════════════════════════════════════════════

@app.post(
    "/cart",
    response_model=schemas.CartItemResponse,
    status_code=201,
    tags=["Cart"],
    summary="Добавить товар в корзину",
)
def add_to_cart(
    payload: schemas.CartAddRequest,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Добавляет товар в корзину текущего пользователя.  
    Если товар уже есть — увеличивает quantity.
    """
    product = db.query(models.Product).filter(models.Product.id == payload.product_id).first()
    if not product:
        raise HTTPException(status_code=404, detail="Товар не найден")

    # Проверяем, есть ли уже такой товар в корзине
    item = db.query(models.CartItem).filter(
        models.CartItem.user_id    == current_user.id,
        models.CartItem.product_id == payload.product_id,
    ).first()

    if item:
        item.quantity += payload.quantity
    else:
        item = models.CartItem(
            user_id=current_user.id,
            product_id=payload.product_id,
            quantity=payload.quantity,
        )
        db.add(item)

    db.commit()
    db.refresh(item)

    return {
        "id":         item.id,
        "product_id": item.product_id,
        "product":    item.product,
        "quantity":   item.quantity,
        "subtotal":   round(item.product.price * item.quantity, 2),
    }


@app.get(
    "/cart",
    response_model=schemas.CartResponse,
    tags=["Cart"],
    summary="Просмотр своей корзины",
)
def get_cart(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Возвращает все позиции корзины и итоговую сумму."""
    items = db.query(models.CartItem).filter(models.CartItem.user_id == current_user.id).all()
    cart_items = [
        {
            "id":         i.id,
            "product_id": i.product_id,
            "product":    i.product,
            "quantity":   i.quantity,
            "subtotal":   round(i.product.price * i.quantity, 2),
        }
        for i in items
    ]
    total = round(sum(ci["subtotal"] for ci in cart_items), 2)
    return {"items": cart_items, "total": total}


@app.delete(
    "/cart/{item_id}",
    status_code=204,
    tags=["Cart"],
    summary="Удалить позицию из корзины",
)
def delete_cart_item(
    item_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Удаляет позицию из корзины. Нельзя удалить чужую позицию."""
    item = db.query(models.CartItem).filter(
        models.CartItem.id      == item_id,
        models.CartItem.user_id == current_user.id,  # ← защита от чужих корзин
    ).first()
    if not item:
        raise HTTPException(status_code=404, detail="Позиция не найдена")
    db.delete(item)
    db.commit()
