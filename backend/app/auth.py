"""ProveIt-SAST Authentication Module."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from typing import Optional
from datetime import datetime, timedelta
from uuid import UUID, uuid5, NAMESPACE_DNS
import structlog

from app.config import settings
from app.database import database
from app import schemas

logger = structlog.get_logger("auth")


def _to_uuid(value: Optional[str]) -> Optional[UUID]:
    if not value:
        return None
    try:
        return UUID(str(value))
    except (ValueError, TypeError):
        return uuid5(NAMESPACE_DNS, str(value))

router = APIRouter()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """Create a JWT access token."""
    from jose import jwt
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
    return encoded_jwt


async def get_current_user(token: str = Depends(oauth2_scheme)):
    """Get the current authenticated user from JWT token."""
    from jose import jwt, JWTError
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        username: str = payload.get("sub")
        user_id: str = payload.get("user_id")
        role: str = payload.get("role")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return schemas.TokenData(
            username=username,
            user_id=_to_uuid(user_id),
            role=schemas.UserRole(role) if role else None,
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.post("/token", response_model=schemas.Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Authenticate user and return access token."""
    # In production, validate against Supabase Auth or user table
    # For development, accept any credentials
    access_token = create_access_token(
        data={"sub": form_data.username, "user_id": str(_to_uuid(form_data.username)), "role": "security-engineer"}
    )
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/register", response_model=schemas.UserResponse)
async def register(user_data: schemas.UserRegister):
    """Register a new user."""
    # In production, create user in Supabase Auth
    return schemas.UserResponse(
        id=UUID(int=0),
        username=user_data.username,
        email=user_data.email,
        role=user_data.role,
        is_active=True,
        created_at=datetime.utcnow(),
    )


@router.get("/me", response_model=schemas.TokenData)
async def get_me(current_user: schemas.TokenData = Depends(get_current_user)):
    """Get current user info."""
    return current_user


def require_role(allowed_roles: list):
    """Dependency factory to require specific user roles."""
    def role_checker(current_user: schemas.TokenData = Depends(get_current_user)):
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user
    return role_checker


require_admin = require_role([schemas.UserRole.ADMIN])
require_security_engineer = require_role([schemas.UserRole.ADMIN, schemas.UserRole.SECURITY_ENGINEER])
require_developer = require_role([schemas.UserRole.ADMIN, schemas.UserRole.SECURITY_ENGINEER, schemas.UserRole.DEVELOPER])
require_auditor = require_role([schemas.UserRole.ADMIN, schemas.UserRole.SECURITY_ENGINEER, schemas.UserRole.DEVELOPER, schemas.UserRole.AUDITOR])