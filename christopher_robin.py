import argparse
import hashlib
import json
import os
import signal
import socket
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from logging import Formatter, getLogger
from logging.handlers import RotatingFileHandler
from typing import Any, Callable, Deque, Dict, List, Optional
from urllib import error as urlerror
from urllib import request as urlrequest

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


# Utility helpers
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def make_event(event_type: str, actor: str, details: Dict[str, Any]) -> Dict[str, Any]:
    """Create a normalized event dictionary with timestamp and host information."""
    return {
        "timestamp": utc_now_iso(),
        "host": socket.gethostname(),
        "event_type": event_type,
        "actor": actor or "N/A",
        "details": details,
    }


def compute_sha256(path: str) -> Optional[str]:
    """Compute SHA256 for a file path, returning None if it cannot be read."""
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            hasher = hashlib.sha256()
            for chunk in iter(lambda: f.read(8192), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        return None
    except Exception:
        return None


class ConfigLoader:
    """Loads and validates JSON configuration for ChristopherRobin."""

    REQUIRED_KEYS = {
        "log_dir",
        "events_log",
        "alerts_log",
        "max_log_size_bytes",
        "backup_log_files",
        "heartbeat_interval_seconds",
        "paths_to_watch",
        "user_executable_extensions",
        "suspicious_child_processes",
        "suspicious_parent_processes",
        "auth_bruteforce_window_seconds",
        "auth_bruteforce_threshold",
        "threat_intel",
    }

    def __init__(self, path: str):
        self.path = path
        self.config: Dict[str, Any] = {}

    def load(self) -> Dict[str, Any]:
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"Config file not found at {self.path}")

        with open(self.path, "r", encoding="utf-8") as f:
            self.config = json.load(f)

        missing = self.REQUIRED_KEYS - set(self.config.keys())
        if missing:
            raise ValueError(f"Missing required config keys: {', '.join(sorted(missing))}")

        threat_cfg = self.config.get("threat_intel", {})
        if not isinstance(threat_cfg, dict):
            raise ValueError("threat_intel must be an object")
        ti_missing = {"enabled", "refresh_hours", "sources", "local_cache_file"} - set(threat_cfg.keys())
        if ti_missing:
            raise ValueError(f"Missing required threat_intel keys: {', '.join(sorted(ti_missing))}")
        threat_cfg.setdefault("sources", [])

        # Optional tuning knobs with sensible defaults
        self.config.setdefault("process_poll_interval_seconds", 2)
        self.config.setdefault("observer_event_timeout_seconds", 1)
        return self.config


def setup_logger(name: str, log_file: str, max_bytes: int, backups: int) -> Any:
    """Configure a rotating file logger that writes raw messages."""
    logger = getLogger(name)
    logger.setLevel("INFO")
    logger.propagate = False

    handler = RotatingFileHandler(log_file, maxBytes=max_bytes, backupCount=backups)
    handler.setFormatter(Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


class ThreatIntelCache:
    """Caches malicious hashes from configured threat intel sources."""

    def __init__(self, config: Dict[str, Any], alerts_logger: Any):
        self.alerts_logger = alerts_logger
        ti_cfg = config.get("threat_intel", {})
        self.enabled = bool(ti_cfg.get("enabled", False))
        self.refresh_hours = int(ti_cfg.get("refresh_hours", 24))
        self.sources = ti_cfg.get("sources", [])
        self.cache_file = ti_cfg.get("local_cache_file")
        self.malicious_hashes: set[str] = set()
        self._lock = threading.Lock()
        if self.enabled:
            self._load_or_refresh()

    def _warn(self, message: str) -> None:
        self.alerts_logger.warning(f"[{utc_now_iso()}] [WARN] [ThreatIntel] {message}")

    def _cache_is_fresh(self) -> bool:
        if not self.cache_file or not os.path.exists(self.cache_file):
            return False
        age_hours = (time.time() - os.path.getmtime(self.cache_file)) / 3600
        return age_hours < self.refresh_hours

    def _load_cache(self) -> bool:
        if not self.cache_file or not os.path.exists(self.cache_file):
            return False
        try:
            with open(self.cache_file, "r", encoding="utf-8") as f:
                payload = json.load(f)
            cached_hashes = payload.get("hashes") or payload.get("malicious_hashes") or []
            with self._lock:
                self.malicious_hashes = {str(h).lower() for h in cached_hashes if h}
            return True
        except Exception as exc:
            self._warn(f"Failed to load cache from {self.cache_file}: {exc}")
            return False

    def _save_cache(self) -> None:
        if not self.cache_file:
            return
        try:
            dir_path = os.path.dirname(self.cache_file)
            if dir_path:
                os.makedirs(dir_path, exist_ok=True)
            payload = {
                "last_refreshed": utc_now_iso(),
                "hashes": sorted(self.malicious_hashes),
                "source_count": len(self.sources),
            }
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
        except Exception as exc:
            self._warn(f"Failed to write cache to {self.cache_file}: {exc}")

    def _extract_hashes(self, data: Any, hash_field: str) -> set[str]:
        hashes: set[str] = set()
        if isinstance(data, list):
            for item in data:
                hashes.update(self._extract_hashes(item, hash_field))
        elif isinstance(data, dict):
            if hash_field in data and isinstance(data[hash_field], (str, int)):
                hashes.add(str(data[hash_field]))
            for value in data.values():
                if isinstance(value, (list, dict)):
                    hashes.update(self._extract_hashes(value, hash_field))
        elif isinstance(data, str) and not hash_field:
            hashes.add(data)
        return {h.lower() for h in hashes if h}

    def _download_and_parse_source(self, source: Dict[str, Any]) -> set[str]:
        name = source.get("name", "unknown")
        url = source.get("url")
        fmt = str(source.get("format", "")).lower()
        hash_field = source.get("hash_field")
        if not url or not hash_field:
            raise ValueError(f"source '{name}' missing url or hash_field")
        if fmt != "json":
            raise ValueError(f"source '{name}' uses unsupported format '{fmt}'")
        req = urlrequest.Request(url, headers={"User-Agent": "ChristopherRobin/1.0"})
        try:
            with urlrequest.urlopen(req, timeout=15) as resp:
                raw = resp.read()
        except (urlerror.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"network error retrieving {url}: {exc}") from exc
        try:
            parsed = json.loads(raw.decode("utf-8", errors="ignore"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid json from {url}: {exc}") from exc
        hashes = self._extract_hashes(parsed, hash_field)
        if not hashes:
            self._warn(f"No hashes found in source '{name}'")
        return hashes

    def _refresh_from_sources(self) -> bool:
        combined: set[str] = set()
        for source in self.sources:
            try:
                combined.update(self._download_and_parse_source(source))
            except Exception as exc:
                self._warn(f"Failed to refresh source '{source.get('name', 'unknown')}': {exc}")
        if combined:
            with self._lock:
                self.malicious_hashes = combined
            self._save_cache()
            return True
        self._warn("No threat intel hashes loaded from sources; using existing cache if available")
        return False

    def _load_or_refresh(self) -> None:
        loaded = False
        if self._cache_is_fresh():
            loaded = self._load_cache()
            if loaded:
                return
        refreshed = self._refresh_from_sources()
        if refreshed:
            return
        if not loaded:
            self._load_cache()

    def is_malicious_hash(self, sha256: str) -> bool:
        if not self.enabled or not sha256:
            return False
        with self._lock:
            return sha256.lower() in self.malicious_hashes


class AlertEngine:
    """Evaluates events against alerting rules."""

    def __init__(self, config: Dict[str, Any], alerts_logger: Any, threat_intel_cache: Optional[ThreatIntelCache]):
        self.config = config
        self.alerts_logger = alerts_logger
        self.threat_intel_cache = threat_intel_cache
        self.alert_count = 0
        self.alert_count_lock = threading.Lock()
        self.auth_failures: Dict[str, Deque[datetime]] = defaultdict(deque)
        self.rules = self._build_rules()
        self.rules_by_id = {rule["id"]: rule for rule in self.rules}

    def _build_rules(self) -> List[Dict[str, Any]]:
        suspicious_children = {p.lower() for p in self.config["suspicious_child_processes"]}
        suspicious_parents = {p.lower() for p in self.config["suspicious_parent_processes"]}
        executable_exts = {ext.lower() for ext in self.config["user_executable_extensions"]}
        watch_paths = [p.lower() for p in self.config["paths_to_watch"]]

        def rule1_match(event: Dict[str, Any]) -> bool:
            if event.get("event_type") != "process":
                return False
            details = event.get("details", {})
            parent = str(details.get("parent_name", "")).lower()
            child = str(details.get("process_name", "")).lower()
            return parent in suspicious_parents and child in suspicious_children

        def rule1_summary(event: Dict[str, Any]) -> str:
            d = event["details"]
            return (
                f"user={event.get('actor')} parent={d.get('parent_name')} "
                f"child={d.get('process_name')} pid={d.get('pid')} ppid={d.get('ppid')}"
            )

        def rule2_match(event: Dict[str, Any]) -> bool:
            if event.get("event_type") != "auth":
                return False
            details = event.get("details", {})
            if details.get("outcome") != "failed":
                return False
            username = details.get("username", "unknown")
            now = datetime.utcnow()
            window = timedelta(seconds=self.config["auth_bruteforce_window_seconds"])
            failures = self.auth_failures[username]
            failures.append(now)
            cutoff = now - window
            while failures and failures[0] < cutoff:
                failures.popleft()
            return len(failures) > self.config["auth_bruteforce_threshold"]

        def rule2_summary(event: Dict[str, Any]) -> str:
            username = event["details"].get("username", "unknown")
            count = len(self.auth_failures.get(username, []))
            return f"auth failures user={username} count={count} within_window_s={self.config['auth_bruteforce_window_seconds']}"

        def rule3_match(event: Dict[str, Any]) -> bool:
            if event.get("event_type") != "file":
                return False
            details = event.get("details", {})
            action = details.get("event_action")
            if action not in {"created", "modified"}:
                return False
            path = str(details.get("path", "")).lower()
            ext = str(details.get("extension", "")).lower()
            if ext not in executable_exts:
                return False
            return any(path.startswith(watch) for watch in watch_paths)

        def rule3_summary(event: Dict[str, Any]) -> str:
            d = event["details"]
            return f"executable {d.get('event_action')} at {d.get('path')}"

        def known_bad_match(event: Dict[str, Any]) -> bool:
            if event.get("event_type") not in {"process", "file"}:
                return False
            details = event.get("details", {})
            sha = details.get("sha256")
            if not sha:
                return False
            if details.get("sha256_is_known_bad") is True:
                return True
            if self.threat_intel_cache:
                try:
                    return self.threat_intel_cache.is_malicious_hash(str(sha))
                except Exception:
                    self.alerts_logger.warning(
                        f"[{utc_now_iso()}] [WARN] [ThreatIntelCheck] failed for sha={sha}",
                        exc_info=True,
                    )
            return False

        def known_bad_summary(event: Dict[str, Any]) -> str:
            details = event.get("details", {})
            sha = details.get("sha256")
            if event.get("event_type") == "file":
                return f"Known bad hash observed for file path={details.get('path')} sha256={sha}"
            return (
                f"Known bad hash observed process={details.get('process_name')} exe={details.get('exe_path')} "
                f"sha256={sha}"
            )

        return [
            {
                "id": "SuspiciousChildProcess",
                "description": "High-risk child process spawned by office or browser process",
                "severity": "HIGH",
                "match_func": rule1_match,
                "build_summary": rule1_summary,
            },
            {
                "id": "AuthBruteforcePattern",
                "description": "Multiple failed authentication attempts within a short window",
                "severity": "MEDIUM",
                "match_func": rule2_match,
                "build_summary": rule2_summary,
            },
            {
                "id": "ExecutableDroppedInUserPath",
                "description": "New or modified executable-like file in user path",
                "severity": "MEDIUM",
                "match_func": rule3_match,
                "build_summary": rule3_summary,
            },
            {
                "id": "KnownBadHash",
                "description": "Known malicious binary hash observed",
                "severity": "CRITICAL",
                "match_func": known_bad_match,
                "build_summary": known_bad_summary,
            },
        ]

    def handle_event(self, event: Dict[str, Any]) -> int:
        triggered = 0
        for rule in self.rules:
            try:
                if rule["match_func"](event):
                    alert = self._build_alert(rule, event)
                    self._log_alert(alert)
                    triggered += 1
            except Exception:
                self.alerts_logger.error(
                    f"[{utc_now_iso()}] [ERROR] [RuleError] rule={rule.get('id')} "
                    f"event_json={json.dumps(event)}",
                    exc_info=True,
                )
        with self.alert_count_lock:
            self.alert_count += triggered
        return triggered

    def _build_alert(self, rule: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "timestamp": utc_now_iso(),
            "host": socket.gethostname(),
            "rule_id": rule["id"],
            "severity": rule["severity"],
            "summary": rule["build_summary"](event),
            "event": event,
        }

    def _log_alert(self, alert: Dict[str, Any]) -> None:
        prefix = (
            f"[{alert['timestamp']}] [{alert['severity']}] [{alert['rule_id']}] "
            f"{alert['summary']} event_json="
        )
        self.alerts_logger.info(prefix + json.dumps(alert))

    def consume_alert_count(self) -> int:
        with self.alert_count_lock:
            count = self.alert_count
            self.alert_count = 0
        return count


class EventBus:
    """Dispatches events to loggers and alert engine, while tracking counts."""

    def __init__(self, events_logger: Any, alert_engine: AlertEngine):
        self.events_logger = events_logger
        self.alert_engine = alert_engine
        self.event_count = 0
        self.event_count_lock = threading.Lock()

    def submit(self, event: Dict[str, Any]) -> None:
        try:
            self.events_logger.info(json.dumps(event))
        except Exception:
            # Fallback to stdout if logging fails
            print(f"Failed to write event: {event}", file=sys.stderr)
        finally:
            with self.event_count_lock:
                self.event_count += 1
        try:
            self.alert_engine.handle_event(event)
        except Exception:
            self.alert_engine.alerts_logger.error(
                f"[{utc_now_iso()}] [ERROR] [AlertEngineFailure] event_json={json.dumps(event)}",
                exc_info=True,
            )

    def consume_event_count(self) -> int:
        with self.event_count_lock:
            count = self.event_count
            self.event_count = 0
        return count


class ProcessWatcher(threading.Thread):
    """Polls psutil for new processes and emits process events."""

    def __init__(
        self,
        event_bus: EventBus,
        config: Dict[str, Any],
        stop_event: threading.Event,
        threat_intel_cache: Optional[ThreatIntelCache],
    ):
        super().__init__(daemon=True)
        self.event_bus = event_bus
        self.config = config
        self.stop_event = stop_event
        self.known_pids: set[int] = set()
        self.poll_interval = float(self.config["process_poll_interval_seconds"])
        self.threat_intel_cache = threat_intel_cache

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self._poll_processes()
            except Exception:
                self.event_bus.alert_engine.alerts_logger.error(
                    f"[{utc_now_iso()}] [ERROR] [ProcessWatcher] unexpected error",
                    exc_info=True,
                )
            self.stop_event.wait(self.poll_interval)

    def _poll_processes(self) -> None:
        current_pids = set(psutil.pids())
        new_pids = current_pids - self.known_pids
        self.known_pids = current_pids

        for pid in new_pids:
            try:
                proc = psutil.Process(pid)
                with proc.oneshot():
                    ppid = proc.ppid()
                    name = proc.name()
                    exe = proc.exe() if proc.exe() else ""
                    cmdline = " ".join(proc.cmdline())
                    username = proc.username() if proc.username() else "N/A"
                    parent_name = ""
                    try:
                        parent = proc.parent()
                        parent_name = parent.name() if parent else ""
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        parent_name = ""
                sha256 = compute_sha256(exe)
                details = {
                    "pid": pid,
                    "ppid": ppid,
                    "process_name": name,
                    "parent_name": parent_name,
                    "exe_path": exe,
                    "cmdline": cmdline,
                    "username": username,
                }
                if sha256:
                    details["sha256"] = sha256
                    if self.threat_intel_cache and self.threat_intel_cache.is_malicious_hash(sha256):
                        details["sha256_is_known_bad"] = True
                event = make_event("process", username, details)
                self.event_bus.submit(event)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                self.event_bus.alert_engine.alerts_logger.error(
                    f"[{utc_now_iso()}] [ERROR] [ProcessWatcher] failed to handle pid={pid}",
                    exc_info=True,
                )


class ExecutableEventHandler(FileSystemEventHandler):
    """Handles filesystem events and emits file events for executable-like files."""

    def __init__(
        self,
        event_bus: EventBus,
        config: Dict[str, Any],
        threat_intel_cache: Optional[ThreatIntelCache],
    ):
        super().__init__()
        self.event_bus = event_bus
        self.config = config
        self.threat_intel_cache = threat_intel_cache
        self.executable_exts = {ext.lower() for ext in config["user_executable_extensions"]}

    def on_created(self, event) -> None:
        self._handle_event(event, "created")

    def on_modified(self, event) -> None:
        self._handle_event(event, "modified")

    def _handle_event(self, event, action: str) -> None:
        if event.is_directory:
            return
        path = os.path.normpath(event.src_path)
        _, ext = os.path.splitext(path)
        if ext.lower() not in self.executable_exts:
            return
        sha256 = compute_sha256(path)
        details = {
            "path": path,
            "event_action": action,
            "extension": ext,
        }
        if sha256:
            details["sha256"] = sha256
            if self.threat_intel_cache and self.threat_intel_cache.is_malicious_hash(sha256):
                details["sha256_is_known_bad"] = True
        evt = make_event("file", actor="N/A", details=details)
        self.event_bus.submit(evt)


class FileWatcher:
    """Wraps watchdog observer to watch configured paths."""

    def __init__(
        self,
        event_bus: EventBus,
        config: Dict[str, Any],
        stop_event: threading.Event,
        threat_intel_cache: Optional[ThreatIntelCache],
    ):
        self.event_bus = event_bus
        self.config = config
        self.stop_event = stop_event
        self.observer = Observer()
        self.handler = ExecutableEventHandler(event_bus, config, threat_intel_cache)

    def start(self) -> None:
        for path in self.config["paths_to_watch"]:
            normalized = os.path.normpath(path)
            if not os.path.exists(normalized):
                self.event_bus.alert_engine.alerts_logger.error(
                    f"[{utc_now_iso()}] [ERROR] [FileWatcher] path does not exist: {normalized}"
                )
                continue
            self.observer.schedule(self.handler, normalized, recursive=True)
        self.observer.start()
        threading.Thread(target=self._monitor_stop, daemon=True).start()

    def _monitor_stop(self) -> None:
        while not self.stop_event.is_set():
            time.sleep(self.config["observer_event_timeout_seconds"])
        self.observer.stop()
        self.observer.join()


class Heartbeat(threading.Thread):
    """Periodically writes heartbeat entries with event/alert counters."""

    def __init__(
        self,
        event_bus: EventBus,
        alert_engine: AlertEngine,
        alerts_logger: Any,
        interval_seconds: int,
        stop_event: threading.Event,
    ):
        super().__init__(daemon=True)
        self.event_bus = event_bus
        self.alert_engine = alert_engine
        self.alerts_logger = alerts_logger
        self.interval_seconds = interval_seconds
        self.stop_event = stop_event

    def run(self) -> None:
        while not self.stop_event.wait(self.interval_seconds):
            try:
                self._emit_heartbeat()
            except Exception:
                self.alerts_logger.error(
                    f"[{utc_now_iso()}] [ERROR] [Heartbeat] failure",
                    exc_info=True,
                )

    def _emit_heartbeat(self) -> None:
        events_count = self.event_bus.consume_event_count()
        alerts_count = self.alert_engine.consume_alert_count()
        alert = {
            "timestamp": utc_now_iso(),
            "host": socket.gethostname(),
            "rule_id": "Heartbeat",
            "severity": "INFO",
            "summary": f"events_last_interval={events_count} alerts_last_interval={alerts_count}",
            "event": None,
        }
        prefix = (
            f"[{alert['timestamp']}] [INFO] [Heartbeat] "
            f"events_last_interval={events_count} alerts_last_interval={alerts_count} event_json="
        )
        self.alerts_logger.info(prefix + json.dumps(alert))


def record_auth_failure(event_bus: EventBus, username: str, source: str) -> None:
    """Stub for recording authentication failures; can be called manually or from tests."""
    details = {
        "username": username,
        "source": source,
        "outcome": "failed",
    }
    event = make_event("auth", actor=username, details=details)
    event_bus.submit(event)


def ensure_log_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def setup_logging_from_config(config: Dict[str, Any]) -> Dict[str, Any]:
    log_dir = config["log_dir"]
    ensure_log_dir(log_dir)
    events_log_path = os.path.join(log_dir, config["events_log"])
    alerts_log_path = os.path.join(log_dir, config["alerts_log"])

    events_logger = setup_logger(
        "ChristopherRobinEvents",
        events_log_path,
        config["max_log_size_bytes"],
        config["backup_log_files"],
    )
    alerts_logger = setup_logger(
        "ChristopherRobinAlerts",
        alerts_log_path,
        config["max_log_size_bytes"],
        config["backup_log_files"],
    )
    return {"events": events_logger, "alerts": alerts_logger}


def main() -> None:
    parser = argparse.ArgumentParser(description="ChristopherRobin monitoring tool")
    parser.add_argument(
        "--config",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "christopher_robin_config.json"),
        help="Path to configuration JSON file",
    )
    args = parser.parse_args()

    try:
        config = ConfigLoader(args.config).load()
    except Exception as exc:  # pragma: no cover - startup fatal
        print(f"Failed to load config: {exc}", file=sys.stderr)
        sys.exit(1)

    loggers = setup_logging_from_config(config)
    alerts_logger = loggers["alerts"]

    threat_intel_cache = ThreatIntelCache(config, alerts_logger)
    alert_engine = AlertEngine(config, alerts_logger, threat_intel_cache)
    event_bus = EventBus(loggers["events"], alert_engine)

    stop_event = threading.Event()

    process_watcher = ProcessWatcher(event_bus, config, stop_event, threat_intel_cache)
    file_watcher = FileWatcher(event_bus, config, stop_event, threat_intel_cache)
    heartbeat = Heartbeat(
        event_bus,
        alert_engine,
        alerts_logger,
        int(config["heartbeat_interval_seconds"]),
        stop_event,
    )

    alerts_logger.info(f"[{utc_now_iso()}] [INFO] [Startup] ChristopherRobin starting")

    process_watcher.start()
    file_watcher.start()
    heartbeat.start()

    def handle_shutdown(signum=None, frame=None) -> None:
        alerts_logger.info(f"[{utc_now_iso()}] [INFO] [Shutdown] received signal {signum}")
        stop_event.set()

    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    try:
        while not stop_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        handle_shutdown()
    finally:
        stop_event.set()
        process_watcher.join(timeout=5)
        heartbeat.join(timeout=5)
        alerts_logger.info(f"[{utc_now_iso()}] [INFO] [Shutdown] ChristopherRobin stopped cleanly")


if __name__ == "__main__":
    main()
