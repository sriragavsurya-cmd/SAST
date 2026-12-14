"""ProveIt-SAST API Gateway - Main FastAPI Application."""

from fastapi import FastAPI, Depends, HTTPException, status, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from contextlib import asynccontextmanager
from typing import List, Dict, Any, Optional
from uuid import UUID
import asyncio
import json
import structlog

from app.config import settings
from app.database import connect_db, disconnect_db, database
from app.logging import configure_logging, get_logger
from app.middleware import RateLimitMiddleware, SecurityHeadersMiddleware, RequestLoggingMiddleware
from app.supabase_client import get_supabase, supabase
from app import schemas
from app import auth
from app.api import routes_projects
from app.api import routes_scans
from app.api import routes_alerts
from app.api import routes_orchestrator
from app.api import routes_evidence
from app.api import routes_reports
from app.api import routes_analytics
from app.api import routes_mcp

logger = get_logger("api_gateway")

# WebSocket connection manager for real-time updates
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.project_subscriptions: Dict[str, List[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, project_id: Optional[str] = None):
        await websocket.accept()
        self.active_connections.append(websocket)
        if project_id:
            if project_id not in self.project_subscriptions:
                self.project_subscriptions[project_id] = []
            self.project_subscriptions[project_id].append(websocket)
        logger.info("websocket_connected", project_id=project_id, total=len(self.active_connections))

    def disconnect(self, websocket: WebSocket, project_id: Optional[str] = None):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        if project_id and project_id in self.project_subscriptions:
            if websocket in self.project_subscriptions[project_id]:
                self.project_subscriptions[project_id].remove(websocket)
        logger.info("websocket_disconnected", project_id=project_id, total=len(self.active_connections))

    async def broadcast(self, message: Dict[str, Any], project_id: Optional[str] = None):
        if project_id and project_id in self.project_subscriptions:
            connections = self.project_subscriptions[project_id]
        else:
            connections = self.active_connections

        if connections:
            message_str = json.dumps(message, default=str)
            await asyncio.gather(
                *[conn.send_text(message_str) for conn in connections],
                return_exceptions=True
            )


manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    configure_logging()
    try:
        await connect_db()
        logger.info("application_started", database="connected")
    except Exception as e:
        logger.warning("application_started", database="disconnected", error=str(e))
    yield
    try:
        await disconnect_db()
    except Exception:
        pass
    logger.info("application_shutdown")


app = FastAPI(
    title="ProveIt-SAST",
    description="Exploitability-Proven Static Analysis for Intelligent Vulnerability Detection and Triage",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Trusted host middleware
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["*"],
)

# Security headers middleware
app.add_middleware(SecurityHeadersMiddleware)

# Rate limiting middleware
app.add_middleware(RateLimitMiddleware)

# Request logging middleware
app.add_middleware(RequestLoggingMiddleware)

# =============================================================================
# Health Check
# =============================================================================

@app.get("/health", tags=["health"])
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": "1.0.0",
        "environment": settings.app_env,
    }


@app.get("/health/db", tags=["health"])
async def db_health_check():
    """Database health check."""
    try:
        await database.execute("SELECT 1")
        return {"status": "healthy", "database": "connected"}
    except Exception as e:
        logger.error("db_health_failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection failed",
        )


# =============================================================================
# WebSocket Endpoint for Real-time Updates
# =============================================================================

@app.websocket("/ws/{project_id}")
async def websocket_endpoint(websocket: WebSocket, project_id: str):
    """WebSocket endpoint for real-time alert processing updates."""
    await manager.connect(websocket, project_id)
    try:
        while True:
            data = await websocket.receive_text()
            # Echo back for connection keepalive
            await websocket.send_text(json.dumps({"type": "ack", "data": data}))
    except WebSocketDisconnect:
        manager.disconnect(websocket, project_id)


@app.websocket("/ws")
async def websocket_global(websocket: WebSocket):
    """Global WebSocket endpoint for all updates."""
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            await websocket.send_text(json.dumps({"type": "ack", "data": data}))
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# =============================================================================
# Include Route Modules
# =============================================================================

app.include_router(routes_projects.router, prefix="/api/v1/projects", tags=["projects"])
app.include_router(routes_scans.router, prefix="/api/v1/scans", tags=["scans"])
app.include_router(routes_alerts.router, prefix="/api/v1/alerts", tags=["alerts"])
app.include_router(routes_orchestrator.router, prefix="/api/v1/orchestrator", tags=["orchestrator"])
app.include_router(routes_evidence.router, prefix="/api/v1/evidence", tags=["evidence"])
app.include_router(routes_reports.router, prefix="/api/v1/reports", tags=["reports"])
app.include_router(routes_analytics.router, prefix="/api/v1/analytics", tags=["analytics"])
app.include_router(routes_mcp.router, prefix="/api/v1/mcp", tags=["mcp"])

# Auth routes
app.include_router(auth.router, prefix="/api/v1/auth", tags=["auth"])


# =============================================================================
# Global Exception Handler
# =============================================================================

@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    logger.error("unhandled_exception", error=str(exc), path=request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error"},
    )