"""ProveIt-SAST Docker Sandbox Service - Isolated container execution for proof verification."""

import structlog
import json
import hashlib
import uuid
import time
import os
import tarfile
import io
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

logger = structlog.get_logger("sandbox")


class DockerSandboxService:
    """Manages Docker sandbox containers for isolated proof execution."""

    def __init__(self, docker_host: str = None, network_name: str = "proveit-sandbox-net"):
        self.docker_host = docker_host
        self.network_name = network_name
        self._client = None
        self._network_id = None
        self.active_sandboxes: Dict[str, Dict[str, Any]] = {}
        self._initialized = False

    @property
    def client(self):
        """Lazy Docker client initialization."""
        if self._client is None:
            import docker
            self._client = docker.DockerClient(base_url=self.docker_host)
        return self._client

    async def initialize(self) -> bool:
        """Initialize the Docker sandbox network."""
        if self._initialized:
            return True
        try:
            # Create isolated bridge network
            try:
                network = self.client.networks.create(
                    self.network_name,
                    driver="bridge",
                    options={"com.docker.network.bridge.enable_icc": "false"},
                )
                self._network_id = network.id
            except Exception:
                # Network may already exist
                networks = self.client.networks.list(names=[self.network_name])
                if networks:
                    self._network_id = networks[0].id

            self._initialized = True
            logger.info("sandbox_initialized", network=self.network_name)
            return True
        except Exception as e:
            logger.error("sandbox_init_failed", error=str(e))
            return False

    async def start_sandbox(
        self,
        image_digest: str,
        cpu_limit: str = "1.0",
        memory_limit: str = "512m",
        timeout_seconds: int = 120,
        environment: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Start an isolated Docker sandbox container."""
        if not self._initialized:
            await self.initialize()

        sandbox_id = str(uuid.uuid4())
        container_name = f"proveit-sandbox-{sandbox_id[:12]}"

        try:
            # Security: no network, read-only rootfs, non-root, resource limits
            container = self.client.containers.run(
                image=image_digest,
                name=container_name,
                network=self.network_name,
                detach=True,
                cpu_period=100000,
                cpu_quota=int(float(cpu_limit) * 100000),
                mem_limit=memory_limit,
                memswap_limit=memory_limit,
                network_disabled=True,  # No general internet access
                read_only=True,
                tmpfs={
                    "/tmp": "noexec,nosuid,size=100m",
                    "/run": "noexec,nosuid,size=50m",
                },
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                user="1000:1000",  # Non-root
                environment=environment or {},
                remove=False,  # We'll remove manually for audit
                labels={"proveit-sast": "sandbox", "sandbox-id": sandbox_id},
            )

            sandbox_info = {
                "id": sandbox_id,
                "container_id": container.id,
                "container_name": container_name,
                "image_digest": image_digest,
                "status": "running",
                "cpu_limit": cpu_limit,
                "memory_limit": memory_limit,
                "timeout_seconds": timeout_seconds,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "processes": [],
                "logs": [],
                "pre_snapshot": None,
                "post_snapshot": None,
            }

            self.active_sandboxes[sandbox_id] = sandbox_info
            logger.info("sandbox_started", sandbox_id=sandbox_id, container_id=container.id)

            return {
                "sandbox_id": sandbox_id,
                "container_id": container.id,
                "status": "running",
                "message": "Sandbox started successfully",
            }

        except Exception as e:
            logger.error("sandbox_start_failed", error=str(e))
            raise RuntimeError(f"Failed to start sandbox: {str(e)}")

    async def stop_sandbox(self, sandbox_id: str) -> Dict[str, Any]:
        """Stop and destroy a sandbox container."""
        if sandbox_id not in self.active_sandboxes:
            return {"sandbox_id": sandbox_id, "ack": True, "message": "Sandbox not found (already stopped)"}

        sb = self.active_sandboxes[sandbox_id]
        try:
            container = self.client.containers.get(sb["container_id"])
            container.stop(timeout=10)
            container.remove(v=True, force=True)
        except Exception as e:
            logger.warning("sandbox_stop_error", sandbox_id=sandbox_id, error=str(e))

        sb["status"] = "stopped"
        sb["stopped_at"] = datetime.now(timezone.utc).isoformat()
        del self.active_sandboxes[sandbox_id]

        logger.info("sandbox_stopped", sandbox_id=sandbox_id)
        return {"sandbox_id": sandbox_id, "ack": True, "message": "Sandbox stopped and destroyed"}

    async def inspect_sandbox(self, sandbox_id: str) -> Dict[str, Any]:
        """Inspect a running sandbox (processes, logs)."""
        if sandbox_id not in self.active_sandboxes:
            return {"sandbox_id": sandbox_id, "found": False}

        sb = self.active_sandboxes[sandbox_id]
        try:
            container = self.client.containers.get(sb["container_id"])
            container.reload()

            # Get process list
            processes = []
            try:
                top_result = container.top()
                processes = top_result.get("Processes", [])
            except Exception:
                pass

            # Get logs
            logs = ""
            try:
                logs = container.logs(tail=100).decode("utf-8", errors="replace")
            except Exception:
                pass

            sb["processes"] = processes
            sb["logs"] = logs.split("\n")[-50:] if logs else []
            sb["status"] = container.status

            return {
                "sandbox_id": sandbox_id,
                "found": True,
                "status": container.status,
                "process_list": processes,
                "logs": sb["logs"],
                "image_digest": sb["image_digest"],
                "started_at": sb["started_at"],
            }
        except Exception as e:
            logger.error("sandbox_inspect_failed", sandbox_id=sandbox_id, error=str(e))
            return {"sandbox_id": sandbox_id, "found": False, "error": str(e)}

    async def execute_command(
        self,
        sandbox_id: str,
        command: List[str],
        timeout_seconds: int = 30,
    ) -> Dict[str, Any]:
        """Execute a command inside a running sandbox (read-only, non-destructive)."""
        if sandbox_id not in self.active_sandboxes:
            raise ValueError(f"Sandbox {sandbox_id} not found")

        sb = self.active_sandboxes[sandbox_id]
        try:
            container = self.client.containers.get(sb["container_id"])
            result = container.exec_run(
                command,
                timeout=timeout_seconds,
                workdir="/app",
                user="1000:1000",
            )

            output = result.output.decode("utf-8", errors="replace") if result.output else ""
            exit_code = result.exit_code

            return {
                "sandbox_id": sandbox_id,
                "command": command,
                "exit_code": exit_code,
                "output": output,
                "executed_at": datetime.now(timezone.utc).isoformat(),
            }
        except Exception as e:
            logger.error("sandbox_exec_failed", sandbox_id=sandbox_id, error=str(e))
            raise RuntimeError(f"Command execution failed: {str(e)}")

    async def take_snapshot(self, sandbox_id: str, snapshot_type: str = "filesystem") -> Dict[str, Any]:
        """Take a snapshot of sandbox state for diffing."""
        if sandbox_id not in self.active_sandboxes:
            raise ValueError(f"Sandbox {sandbox_id} not found")

        sb = self.active_sandboxes[sandbox_id]
        try:
            container = self.client.containers.get(sb["container_id"])

            if snapshot_type == "filesystem":
                # Get filesystem listing of /app
                result = container.exec_run(["find", "/app", "-type", "f", "-printf", "%p %s %T@\\n"])
                output = result.output.decode("utf-8", errors="replace") if result.output else ""
                snapshot = {
                    "type": "filesystem",
                    "sandbox_id": sandbox_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "data": output,
                }
            elif snapshot_type == "processes":
                top_result = container.top()
                snapshot = {
                    "type": "processes",
                    "sandbox_id": sandbox_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "data": top_result.get("Processes", []),
                }
            else:
                raise ValueError(f"Unknown snapshot type: {snapshot_type}")

            if snapshot_type == "filesystem":
                sb["pre_snapshot"] = snapshot
            return snapshot

        except Exception as e:
            logger.error("sandbox_snapshot_failed", sandbox_id=sandbox_id, error=str(e))
            raise RuntimeError(f"Snapshot failed: {str(e)}")

    async def compute_diff(
        self,
        sandbox_id: str,
        pre_snapshot: Dict[str, Any],
        post_snapshot: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Compute filesystem and process diff between two snapshots."""
        sb = self.active_sandboxes.get(sandbox_id, {})

        fs_diff = {"added": [], "removed": [], "modified": [], "unchanged": []}
        proc_diff = {"started": [], "stopped": [], "running": []}

        # Compute filesystem diff
        if pre_snapshot.get("type") == "filesystem" and post_snapshot.get("type") == "filesystem":
            pre_files = self._parse_filesystem_snapshot(pre_snapshot["data"])
            post_files = self._parse_filesystem_snapshot(post_snapshot["data"])

            pre_paths = {f["path"]: f for f in pre_files}
            post_paths = {f["path"]: f for f in post_files}

            fs_diff["added"] = [p for p in post_paths if p not in pre_paths]
            fs_diff["removed"] = [p for p in pre_paths if p not in post_paths]
            fs_diff["unchanged"] = [p for p in pre_paths if p in post_paths]

        # Compute process diff
        if pre_snapshot.get("type") == "processes" and post_snapshot.get("type") == "processes":
            pre_procs = set(p[0] if isinstance(p, list) else str(p) for p in pre_snapshot["data"])
            post_procs = set(p[0] if isinstance(p, list) else str(p) for p in post_snapshot["data"])

            proc_diff["started"] = list(post_procs - pre_procs)
            proc_diff["stopped"] = list(pre_procs - post_procs)
            proc_diff["running"] = list(pre_procs & post_procs)

        sb["post_snapshot"] = post_snapshot

        return {
            "sandbox_id": sandbox_id,
            "filesystem_diff": fs_diff,
            "process_diff": proc_diff,
            "computed_at": datetime.now(timezone.utc).isoformat(),
        }

    def _parse_filesystem_snapshot(self, data: str) -> List[Dict[str, Any]]:
        """Parse filesystem snapshot data."""
        files = []
        for line in data.strip().split("\n"):
            if not line:
                continue
            parts = line.split(" ", 2)
            if len(parts) >= 2:
                files.append({
                    "path": parts[0],
                    "size": int(parts[1]) if parts[1].isdigit() else 0,
                    "timestamp": parts[2] if len(parts) > 2 else "",
                })
        return files

    async def capture_evidence(
        self,
        sandbox_id: str,
        evidence_type: str,
        content: Any,
    ) -> Dict[str, Any]:
        """Capture evidence from a sandbox execution."""
        content_str = json.dumps(content, default=str)
        content_hash = hashlib.sha256(content_str.encode()).hexdigest()

        evidence = {
            "sandbox_id": sandbox_id,
            "evidence_type": evidence_type,
            "content_hash": content_hash,
            "size_bytes": len(content_str),
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }

        logger.info("evidence_captured", sandbox_id=sandbox_id, type=evidence_type, hash=content_hash[:16])
        return evidence

    async def cleanup_all(self):
        """Stop all active sandboxes (for shutdown cleanup)."""
        for sandbox_id in list(self.active_sandboxes.keys()):
            await self.stop_sandbox(sandbox_id)

    def get_sandbox_status(self, sandbox_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of a sandbox."""
        return self.active_sandboxes.get(sandbox_id)

    def list_active_sandboxes(self) -> List[Dict[str, Any]]:
        """List all active sandboxes."""
        return [
            {
                "id": sid,
                "status": sb["status"],
                "image_digest": sb["image_digest"],
                "started_at": sb["started_at"],
            }
            for sid, sb in self.active_sandboxes.items()
        ]


# Global sandbox service instance
sandbox_service = DockerSandboxService()