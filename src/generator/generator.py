"""Synthetic security event generator for the MicroSOC simulation."""

from datetime import datetime, timedelta, timezone
import random
import uuid

from src.generator.schema import EventType, SecurityEvent, SeverityLevel

_USERNAMES: tuple[str, ...] = (
    "alice",
    "bob",
    "charlie",
    "dana",
    "eve",
    "svc_backup",
    "admin",
)
_AUTH_METHODS: tuple[str, ...] = ("password", "ssh_key", "mfa")
_PROTOCOLS: tuple[str, ...] = ("TCP", "UDP")
_COMMON_PORTS: tuple[int, ...] = (22, 80, 443, 3306, 5432, 8080)
_FILE_PATHS: tuple[str, ...] = (
    "/etc/passwd",
    "/var/log/auth.log",
    "/var/www/html/index.html",
    "/opt/app/config.yaml",
    "/home/alice/report.csv",
)
_FILE_ACTIONS: tuple[str, ...] = ("read", "write", "modify", "delete")


class SyntheticLogGenerator:
    """Generate realistic synthetic SecurityEvent objects for testing and simulation."""

    def __init__(self, seed: int | None = None, burst_size: int = 6) -> None:
        """Initialize the generator with an optional random seed and burst size."""
        if burst_size < 1:
            raise ValueError("'burst_size' must be at least 1.")
        self._rng = random.Random(seed)
        self.burst_size = burst_size

    def _random_private_ip(self) -> str:
        """Return a synthetic RFC 1918 private IPv4 address."""
        subnet = self._rng.choice(("10.0.1", "172.16.10", "192.168.1"))
        host = self._rng.randint(10, 240)
        return f"{subnet}.{host}"

    def _build_login_event(
        self,
        timestamp: str,
        forced_failed: bool = False,
        forced_ip: str | None = None,
        forced_user: str | None = None,
    ) -> SecurityEvent:
        """Create a synthetic login SecurityEvent."""
        if forced_failed:
            status = "failed"
            auth_method = "password"
            severity: SeverityLevel = "high"
        else:
            status = "failed" if self._rng.random() < 0.15 else "success"
            auth_method = self._rng.choice(_AUTH_METHODS)
            severity = "medium" if status == "failed" else "low"

        return SecurityEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            timestamp=timestamp,
            event_type="login",
            source_ip=forced_ip or self._random_private_ip(),
            username=forced_user or self._rng.choice(_USERNAMES),
            severity=severity,
            details={
                "status": status,
                "auth_method": auth_method,
            },
        )

    def _build_network_event(self, timestamp: str) -> SecurityEvent:
        """Create a synthetic network SecurityEvent."""
        dest_port = self._rng.choice(_COMMON_PORTS)
        bytes_transferred = self._rng.randint(128, 65536)
        severity: SeverityLevel = "medium" if bytes_transferred > 50000 else "low"

        return SecurityEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            timestamp=timestamp,
            event_type="network",
            source_ip=self._random_private_ip(),
            username=self._rng.choice(_USERNAMES) if self._rng.random() < 0.4 else None,
            severity=severity,
            details={
                "destination_ip": self._random_private_ip(),
                "destination_port": dest_port,
                "protocol": self._rng.choice(_PROTOCOLS),
                "bytes_transferred": bytes_transferred,
            },
        )

    def _build_file_event(self, timestamp: str) -> SecurityEvent:
        """Create a synthetic file SecurityEvent."""
        action = self._rng.choice(_FILE_ACTIONS)
        severity: SeverityLevel = "medium" if action in ("modify", "delete") else "low"

        return SecurityEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            timestamp=timestamp,
            event_type="file",
            source_ip=self._random_private_ip() if self._rng.random() < 0.5 else None,
            username=self._rng.choice(_USERNAMES),
            severity=severity,
            details={
                "file_path": self._rng.choice(_FILE_PATHS),
                "action": action,
            },
        )

    def _plan_normal_types(self, normal_count: int) -> list[EventType]:
        """Build a list of normal event types covering all supported types when possible."""
        base_types: tuple[EventType, ...] = ("login", "network", "file")
        if normal_count == 0:
            return []
        if normal_count <= len(base_types):
            selected = list(base_types[:normal_count])
            self._rng.shuffle(selected)
            return selected

        extra = self._rng.choices(
            base_types,
            weights=(0.4, 0.35, 0.25),
            k=normal_count - len(base_types),
        )
        planned = list(base_types) + extra
        self._rng.shuffle(planned)
        return planned

    def generate_events(
        self,
        count: int = 100,
        include_suspicious: bool = True,
    ) -> list[SecurityEvent]:
        """Generate a list of synthetic SecurityEvent instances."""
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("'count' must be a non-negative integer.")
        if count == 0:
            return []

        burst_count = 0
        if include_suspicious:
            reserve_for_normal = 3 if count >= 3 + self.burst_size else 0
            burst_count = min(self.burst_size, count - reserve_for_normal)

        normal_types = self._plan_normal_types(count - burst_count)
        insert_index = self._rng.randint(0, len(normal_types))

        plan: list[tuple[EventType, bool]] = [(t, False) for t in normal_types]
        if burst_count > 0:
            plan[insert_index:insert_index] = [("login", True)] * burst_count

        events: list[SecurityEvent] = []
        current_time = datetime.now(timezone.utc) - timedelta(minutes=max(count, 10))
        attacker_ip = "192.168.1.250"
        target_user = "admin"

        builders = {
            "login": self._build_login_event,
            "network": self._build_network_event,
            "file": self._build_file_event,
        }

        for event_type, is_burst in plan:
            step_seconds = (
                self._rng.randint(1, 3) if is_burst else self._rng.randint(3, 15)
            )
            current_time += timedelta(seconds=step_seconds)

            if is_burst:
                events.append(
                    self._build_login_event(
                        timestamp=current_time.isoformat(),
                        forced_failed=True,
                        forced_ip=attacker_ip,
                        forced_user=target_user,
                    )
                )
            else:
                events.append(builders[event_type](current_time.isoformat()))

        return events
