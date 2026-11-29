"""SKY VPN (skyvpnx.com) 自动签到脚本。

所有敏感信息只从环境变量 / .env 文件读取，不写入代码。
运行前请复制 .env.example 为 .env 并填写，或在 GitHub Actions 中配置 Secrets。
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

try:  # 容忍非标准 JSON（原脚本使用 demjson3）
    import demjson3
except ImportError:  # pragma: no cover - 可选依赖
    demjson3 = None

try:  # 本地开发可选：从 .env 读取配置
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - 可选依赖
    load_dotenv = None


LOGIN_SUCCESS_WORDS = ("登录成功", "login success", "success")
ALREADY_CHECKED_WORDS = (
    "已签到",
    "已经签到",
    "重复签到",
    "今日已签",
    "今天已签",
    "请勿重复",
    "明天再来",
    "already",
    "duplicate",
    "signed",
)
CHECKIN_SUCCESS_WORDS = ("签到成功", "签到完成", "success", "ok")
CHALLENGE_MARKERS = ("just a moment", "cf-challenge", "challenges.cloudflare.com")


class ConfigError(RuntimeError):
    """配置错误。"""


class AuthError(RuntimeError):
    """登录失败或会话失效。"""


class AlreadyCheckedIn(RuntimeError):
    "服务器判定今日已签到。"


class TransientError(RuntimeError):
    """可重试的网络/服务端错误。"""


class RedactingFilter(logging.Filter):
    """防止密码、Cookie 等敏感信息进入日志。"""

    def __init__(self) -> None:
        super().__init__()
        self._secrets: set[str] = set()

    def add(self, value: str | None) -> None:
        if value and len(value) >= 4:
            self._secrets.add(value)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in sorted(self._secrets, key=len, reverse=True):
            message = message.replace(secret, "***")
        record.msg = message
        record.args = ()
        return True


REDACTOR = RedactingFilter()


@dataclass
class Config:
    domain: str
    username: str
    password: str
    login_path: str = "/auth/login"
    user_path: str = "/user"
    checkin_path: str = "/user/checkin"
    timeout: float = 15.0
    max_retries: int = 3
    retry_backoff: float = 2.0
    state_file: Path = field(default_factory=lambda: Path(".state/checkin.json"))
    log_file: Path = field(default_factory=lambda: Path(".logs/checkin.log"))
    log_level: str = "INFO"
    force: bool = False
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    )

    @staticmethod
    def from_env() -> "Config":
        env_file = os.getenv("ENV_FILE", ".env")
        if load_dotenv and Path(env_file).exists():
            load_dotenv(env_file, override=False)

        domain = os.getenv("DOMAIN", "https://skyvpnx.com").strip().rstrip("/")
        username = os.getenv("USERNAME", "").strip()
        password = os.getenv("PASSWORD", "")

        if not username or not password:
            raise ConfigError(
                "缺少 USERNAME 或 PASSWORD：请在环境变量/.env（本地）"
                "或 GitHub Actions Secrets（CI）中配置。"
            )
        parsed = urlparse(domain)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ConfigError(f"DOMAIN 必须是完整 URL，例如 https://skyvpnx.com，当前为: {domain}")

        def _float(name: str, default: float) -> float:
            try:
                return float(os.getenv(name, str(default)))
            except ValueError:
                return default

        def _int(name: str, default: int) -> int:
            try:
                return int(os.getenv(name, str(default)))
            except ValueError:
                return default

        cfg = Config(
            domain=domain,
            username=username,
            password=password,
            login_path=os.getenv("LOGIN_PATH", "/auth/login"),
            user_path=os.getenv("USER_PATH", "/user"),
            checkin_path=os.getenv("CHECKIN_PATH", "/user/checkin"),
            timeout=_float("REQUEST_TIMEOUT", 15.0),
            max_retries=max(1, _int("MAX_RETRIES", 3)),
            retry_backoff=_float("RETRY_BACKOFF", 2.0),
            state_file=Path(os.getenv("STATE_FILE", ".state/checkin.json")),
            log_file=Path(os.getenv("LOG_FILE", ".logs/checkin.log")),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            force=os.getenv("FORCE_CHECKIN", "").lower() in ("1", "true", "yes"),
        )
        REDACTOR.add(password)
        return cfg

    def url(self, path: str) -> str:
        return urljoin(self.domain + "/", path.lstrip("/"))


def setup_logging(cfg: Config) -> logging.Logger:
    logger = logging.getLogger("skyvpn_checkin")
    logger.setLevel(getattr(logging, cfg.log_level, logging.INFO))
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")

    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    try:
        cfg.log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(cfg.log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError as exc:  # 例如只读文件系统
        logger.warning("无法写入日志文件 %s: %s", cfg.log_file, exc)

    for handler in logger.handlers:
        handler.addFilter(REDACTOR)
    return logger


def parse_json(response: requests.Response) -> dict[str, Any]:
    """优先标准 JSON，失败时用 demjson3 兜底。"""
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        if demjson3 is None:
            raise TransientError(f"响应不是 JSON（HTTP {response.status_code}）")
        try:
            data = demjson3.decode(response.text)
        except Exception as exc:  # noqa: BLE001
            raise TransientError(f"JSON 解析失败: {exc}") from exc
    if not isinstance(data, dict):
        raise TransientError(f"响应 JSON 结构异常: {type(data).__name__}")
    return data


def message_of(payload: dict[str, Any]) -> str:
    return str(payload.get("msg") or payload.get("message") or payload.get("info") or "")


class CheckinClient:
    """维护登录会话，并封装登录/用户页/签到请求。"""

    def __init__(self, cfg: Config, logger: logging.Logger) -> None:
        self.cfg = cfg
        self.log = logger
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": cfg.user_agent,
                "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            }
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, str] | None = None,
        want_json: bool = False,
    ) -> requests.Response | dict[str, Any]:
        url = self.cfg.url(path)
        last_error: Exception | None = None

        for attempt in range(1, self.cfg.max_retries + 1):
            try:
                response = self.session.request(
                    method, url, data=data, timeout=self.cfg.timeout, allow_redirects=True
                )
                body_preview = response.text[:200].lower()
                if response.status_code == 403 and any(m in body_preview for m in CHALLENGE_MARKERS):
                    raise TransientError("站点返回 Cloudflare 验证页，需在浏览器完成验证或更换出口 IP")
                if response.status_code == 429 or response.status_code >= 500:
                    raise TransientError(f"HTTP {response.status_code}")
                if response.status_code >= 400:
                    raise AuthError(f"HTTP {response.status_code}: {path}")
                if want_json:
                    return parse_json(response)
                return response
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                self.log.warning("网络错误（第 %s/%s 次）: %s", attempt, self.cfg.max_retries, exc)
            except TransientError as exc:
                last_error = exc
                self.log.warning("可重试错误（第 %s/%s 次）: %s", attempt, self.cfg.max_retries, exc)

            if attempt < self.cfg.max_retries:
                time.sleep(self.cfg.retry_backoff * (2 ** (attempt - 1)))

        raise TransientError(f"请求 {method} {path} 失败，已重试 {self.cfg.max_retries} 次: {last_error}")

    def login(self) -> None:
        payload = self._request(
            "POST",
            self.cfg.login_path,
            data={
                "email": self.cfg.username,
                "passwd": self.cfg.password,
                "remember_me": "on",
            },
            want_json=True,
        )
        assert isinstance(payload, dict)
        msg = message_of(payload)
        success = any(word in msg.lower() for word in LOGIN_SUCCESS_WORDS) or payload.get("ret") == 1
        if not success:
            raise AuthError(f"登录失败: {msg or payload}")

        for value in self.session.cookies.values():
            REDACTOR.add(value)

        user_page = self._request("GET", self.cfg.user_path)
        assert isinstance(user_page, requests.Response)
        if "/auth/login" in user_page.url:
            raise AuthError("登录后访问 /user 被重定向回登录页，会话未建立")
        self.log.info("登录成功，会话已建立（%s）", self.cfg.domain)

    def checkin(self) -> str:
        """返回 success / already。"""
        for round_no in (1, 2):  # 会话失效时重新登录一次
            try:
                payload = self._request("POST", self.cfg.checkin_path, want_json=True)
                assert isinstance(payload, dict)
                msg = message_of(payload)

                if any(word in msg.lower() for word in ALREADY_CHECKED_WORDS):
                    raise AlreadyCheckedIn(msg or "服务器判定今日已签到")
                if any(word in msg.lower() for word in CHECKIN_SUCCESS_WORDS):
                    self.log.info("签到成功: %s", msg)
                    return "success"
                if payload.get("ret") == 1:
                    self.log.info("签到成功: %s", msg or payload)
                    return "success"

                raise TransientError(f"签到返回未知结果: {msg or payload}")
            except (AuthError, TransientError):
                if round_no == 2:
                    raise
                self.log.warning("签到失败，重新登录后再试（第 1 次重试）")
                self.login()
        raise AuthError("签到失败：会话状态异常")


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        logging.getLogger("skyvpn_checkin").warning("状态文件写入失败 %s: %s", path, exc)


def local_date() -> str:
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")


def main() -> int:
    try:
        cfg = Config.from_env()
    except ConfigError as exc:
        print(f"[配置错误] {exc}", file=sys.stderr)
        return 2

    log = setup_logging(cfg)
    today = local_date()
    state = load_state(cfg.state_file)

    if not cfg.force and state.get("last_checkin_date") == today:
        log.info("今日（%s）已签到，本地状态命中，跳过请求。设置 FORCE_CHECKIN=1 可强制重试。", today)
        return 0

    client = CheckinClient(cfg, log)
    try:
        client.login()
        result = client.checkin()
    except AlreadyCheckedIn as exc:
        log.info("服务器判定无需重复签到: %s", exc)
        result = "already"
    except AuthError as exc:
        log.error("认证失败: %s", exc)
        return 1
    except TransientError as exc:
        log.error("重试后仍失败: %s", exc)
        return 1
    except Exception as exc:  # noqa: BLE001
        log.exception("未预期的错误: %s", exc)
        return 1

    save_state(
        cfg.state_file,
        {
            "last_checkin_date": today,
            "last_status": result,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    log.info("签到流程结束，状态已记录: %s", result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
