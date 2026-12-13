"""ProveIt-SAST Core Configuration Module."""

from functools import lru_cache
from pydantic_settings import BaseSettings
from typing import List, Optional
from pydantic import field_validator


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    app_name: str = "proveit-sast"
    app_env: str = "development"
    app_debug: bool = True
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    frontend_url: str = "http://localhost:3000"

    # Security
    secret_key: str = "change-this-in-production-secret-key-min-32-chars"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    bcrypt_rounds: int = 12

    # CORS - comma-separated string in .env
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    # Supabase / PostgreSQL
    supabase_url: Optional[str] = None
    supabase_anon_key: Optional[str] = None
    supabase_service_role_key: Optional[str] = None
    database_url: str = "postgresql://postgres:postgres@localhost:5432/proveit_sast"

    # JWT
    jwt_secret_key: str = "change-this-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24

    # LLM Provider
    llm_provider: str = "nvidia"
    nvidia_api_key: Optional[str] = None
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    nvidia_model: str = "nemotron-3-4b"
    llm_temperature: float = 0.1
    llm_max_tokens: int = 4000
    llm_timeout_seconds: int = 120

    # Agent token budgets per alert
    planner_token_budget: int = 2000
    reachability_token_budget: int = 5000
    poc_token_budget: int = 8000
    refuter_token_budget: int = 5000
    reporter_token_budget: int = 6000

    # Step limits per agent
    agent_max_steps: int = 10

    # Docker / Sandbox
    docker_host: str = "unix:///var/run/docker.sock"
    sandbox_network: str = "proveit-sandbox-net"
    sandbox_cpu_limit: str = "1.0"
    sandbox_memory_limit: str = "512m"
    sandbox_timeout_seconds: int = 120
    sandbox_image_prefix: str = "proveit-sast"

    # Semgrep
    segrep_enabled: bool = True
    semgrep_rules: str = "auto"

    # CodeQL
    codeql_enabled: bool = True
    codeql_cli_path: str = "codeql"

    # MCP Server Configuration
    sast_mcp_port: int = 8101
    sandbox_build_mcp_port: int = 8102
    sandbox_run_mcp_port: int = 8103
    exploit_proof_mcp_port: int = 8104
    report_mcp_port: int = 8105

    # MCP Server URLs
    sast_mcp_url: str = "http://localhost:8101"
    sandbox_build_mcp_url: str = "http://localhost:8102"
    sandbox_run_mcp_url: str = "http://localhost:8103"
    exploit_proof_mcp_url: str = "http://localhost:8104"
    report_mcp_url: str = "http://localhost:8105"

    # Evidence Storage
    evidence_storage_path: str = "./evidence"
    evidence_max_size_mb: int = 100

    # Audit Logging
    audit_log_enabled: bool = True
    audit_hash_algorithm: str = "sha256"

    # Rate Limiting
    rate_limit_requests_per_minute: int = 60
    rate_limit_burst: int = 10

    # Benchmark
    benchmark_data_path: str = "./benchmarks"
    enable_calibration: bool = False

    # Logging
    log_level: str = "INFO"
    log_format: str = "json"

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_insensitive": True,
        "extra": "ignore",
    }


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


settings = get_settings()