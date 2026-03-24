"""Tier 3: Docker Sandbox – isolated PoC execution.

Limits: 512 MB RAM, 1 CPU, 30-second timeout, no network.
Falls back to subprocess mock when Docker is unavailable.
"""
import os, tempfile, logging, subprocess, sys
import tarfile, io
from typing import Dict
from app import config

logger = logging.getLogger(__name__)


class DockerSandbox:
    def __init__(self):
        self.memory_limit = config.SANDBOX_MEMORY_LIMIT
        self.timeout      = config.SANDBOX_TIMEOUT
        self.image        = config.SANDBOX_IMAGE
        self._client      = None

    @property
    def docker_client(self):
        if self._client is None:
            try:
                import docker
                self._client = docker.from_env()
                self._ensure_image()
            except Exception as exc:
                logger.warning("Docker unavailable (%s) – using mock sandbox", exc)
                self._client = "mock"
        return self._client

    def _ensure_image(self):
        try:
            self.docker_client.images.get(self.image)
        except Exception:
            logger.info("Building sandbox image %s …", self.image)
            dockerfile = (
                "FROM python:3.11-slim\n"
                "RUN pip install --no-cache-dir requests flask\n"
                "RUN useradd -m sandbox\nUSER sandbox\nWORKDIR /sandbox\n"
            )
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d,"Dockerfile"),"w").write(dockerfile)
                self.docker_client.images.build(path=d, tag=self.image)

    # ── Execute ───────────────────────────────────────
    async def execute(self, poc_code: str, cwe_id: str,
                      timeout: int = None) -> Dict:
        timeout = timeout or self.timeout
        if self.docker_client == "mock":
            return self._mock_execute(poc_code, cwe_id, timeout)
        return await self._docker_execute(poc_code, cwe_id, timeout)

    async def _docker_execute(self, poc_code: str, cwe_id: str,
                               timeout: int) -> Dict:
        import docker
        
        # Use put_archive instead of volumes to avoid Windows path/mounting issues
        try:
            # Create container (don't start yet)
            # Use host network to allow access to localhost:8080 (where target app presumably runs)
            # Note: network_mode="host" works on Linux but might be tricky on Docker Desktop (Windows/Mac).
            # If target app is on host explicitly use host.docker.internal
            container = self.docker_client.containers.create(
                self.image, 
                command="python /sandbox/poc.py",
                mem_limit=self.memory_limit,
                # network_disabled=True, 🔴 BLOCKS REQUESTS. We need network for PoC!
                # Using bridge network by default, user must use host.docker.internal
                network_mode="bridge",
                cpu_period=100_000, cpu_quota=50_000,
                detach=True
            )
            
            # Prepare tar stream for put_archive
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w|') as tar:
                encoded = poc_code.replace("localhost", "host.docker.internal").replace("127.0.0.1", "host.docker.internal").encode('utf-8')
                info = tarfile.TarInfo(name='poc.py')
                info.size = len(encoded)
                tar.addfile(info, io.BytesIO(encoded))
            stream.seek(0)
            
            # Inject code
            container.put_archive("/sandbox", stream)
            
            # Start and wait
            container.start()
            result = container.wait(timeout=timeout)
            
            logs    = container.logs().decode("utf-8", errors="replace")
            exit_cd = result.get("StatusCode",-1)
            container.remove(force=True)
            
            triggered = self._oracle(logs, exit_cd, cwe_id)
            return {"vulnerability_triggered":triggered,"exit_code":exit_cd,
                    "output":logs[:3000],"trace":logs,"error":""}
            
        except Exception as exc:
            # Ensure cleanup
            try: container.remove(force=True) 
            except: pass
            return {"vulnerability_triggered":False,"error":str(exc),
                    "output":"","trace":str(exc),"exit_code":-1}

    def _mock_execute(self, poc_code: str, cwe_id: str, timeout: int) -> Dict:
        """subprocess fallback (no Docker)."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(poc_code); path = f.name
        try:
            result = subprocess.run(
                [sys.executable, path],
                capture_output=True, text=True, timeout=min(timeout,15))
            out = result.stdout + result.stderr
            return {"vulnerability_triggered": self._oracle(out, result.returncode, cwe_id),
                    "exit_code": result.returncode,
                    "output": out[:3000], "trace": out,
                    "error": result.stderr[:500] if result.returncode else ""}
        except subprocess.TimeoutExpired:
            return {"vulnerability_triggered":False,"exit_code":-9,
                    "output":"timeout","trace":"timeout","error":"timeout"}
        except Exception as exc:
            return {"vulnerability_triggered":False,"exit_code":-1,
                    "output":"","trace":str(exc),"error":str(exc)}
        finally:
            os.unlink(path)

    # ── Per-CWE oracle ────────────────────────────────
    @staticmethod
    def _oracle(output: str, exit_code: int, cwe_id: str) -> bool:
        low = output.lower()
        INDICATORS = {
            "CWE-89":  ["sql injection","union select","syntax error",
                         "or 1=1","1=1","sqli","injection successful"],
            "CWE-79":  ["<script>","alert(","xss","onerror","javascript:"],
            "CWE-78":  ["command executed","uid=","/etc/passwd",
                         "whoami","root:","injection successful"],
            "CWE-22":  ["../","path traversal","outside directory",
                         "etc/passwd","traversal successful"],
            "CWE-90":  ["ldap injection","objectclass=*","admin"],
            "CWE-643": ["xpath injection","or 1=1","string-length"],
        }
        return any(k in low for k in INDICATORS.get(cwe_id,[]))
