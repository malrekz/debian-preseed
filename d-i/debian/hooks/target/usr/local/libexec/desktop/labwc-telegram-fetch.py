#!/usr/bin/env python3
"""Fetch Telegram group/channel media and links.

This script uses Telethon and the official Telegram API.  It supports a user
session or a bot token.  The authenticated account must already be allowed to
read each requested group or channel.  It does not join chats, bypass access
controls, or remove Telegram's protected-content restrictions.

Install the client dependency once with::

    python3 -m pip install --upgrade telethon

Examples::

    python3 telegram-api-fetch.py
    python3 telegram-api-fetch.py --api-id 12345 --api-hash HASH \
        --entity -1001234567890 --output ./telegram-downloads

The interactive mode prompts for missing values.  The Telethon session file
contains authorization material and must be protected like a password.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import json
import logging
import os
import re
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen


DEFAULT_WORKERS = 4
DEFAULT_TIMEOUT = 60.0
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
LOGGER = logging.getLogger("telegram-api-fetch")

try:
    from telethon import TelegramClient
    from telethon.errors import FloodWaitError, RPCError
except ImportError:  # handled with a focused message in main()
    TelegramClient = None  # type: ignore[assignment]
    FloodWaitError = Exception  # type: ignore[assignment,misc]
    RPCError = Exception  # type: ignore[assignment,misc]


class FetchError(RuntimeError):
    """An expected, user-facing fetch failure."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_name(value: str, fallback: str = "item", max_length: int = 180) -> str:
    """Return a single safe path component without traversal characters."""

    normalized = unicodedata.normalize("NFKC", str(value))
    normalized = re.sub(r"[\x00-\x1f\x7f]", "_", normalized)
    normalized = normalized.replace("/", "_").replace("\\", "_")
    normalized = normalized.strip().strip(".")
    normalized = re.sub(r"\s+", " ", normalized)
    if not normalized or normalized in {".", ".."}:
        normalized = fallback
    if normalized.upper().split(".", 1)[0] in {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "LPT1",
        "LPT2",
        "LPT3",
    }:
        normalized = f"_{normalized}"
    return normalized[:max_length].rstrip(".") or fallback


def clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}>\"'")


def extract_filename_from_url(url: str) -> str:
    name = Path(unquote(urlsplit(url).path)).name
    return safe_name(name or "download", fallback="download")


def state_target_path(root: Path, value: Any, fallback: str) -> Path:
    """Resolve a state-file target while rejecting absolute/path-traversal values."""

    root_resolved = root.resolve()
    candidate_value = Path(str(value)) if value else Path(fallback)
    if candidate_value.is_absolute():
        candidate_value = Path(fallback)
    candidate = (root_resolved / candidate_value).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        candidate = (root_resolved / fallback).resolve()
    return candidate


def extract_urls(message: Any) -> list[str]:
    """Extract visible URLs and Telegram text-entity URLs from a message."""

    found: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if not isinstance(value, str):
            return
        candidate = clean_url(value.strip())
        parts = urlsplit(candidate)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
            return
        if candidate not in seen:
            seen.add(candidate)
            found.append(candidate)

    text = str(getattr(message, "message", None) or "")
    for match in URL_RE.findall(text):
        add(match)
    for entity in getattr(message, "entities", None) or []:
        add(getattr(entity, "url", None))
    return found


def prompt_text(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    value = input(f"{label}{suffix}: ").strip()
    return value if value else (default or "")


def prompt_secret(label: str) -> str:
    return getpass.getpass(f"{label}: ").strip()


def prompt_yes_no(label: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        value = input(f"{label} [{hint}]: ").strip().lower()
        if not value:
            return default
        if value in {"y", "yes"}:
            return True
        if value in {"n", "no"}:
            return False
        print("Please answer yes or no.")


def prompt_int(label: str, default: int, minimum: int = 1) -> int:
    while True:
        value = input(f"{label} [{default}]: ").strip()
        if not value:
            return default
        try:
            parsed = int(value)
        except ValueError:
            print("Please enter a whole number.")
            continue
        if parsed < minimum:
            print(f"Please enter a number of at least {minimum}.")
            continue
        return parsed


def parse_entities(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        for item in value.split(","):
            entity = item.strip()
            if entity and entity not in result:
                result.append(entity)
    if not result:
        raise FetchError("At least one Telegram group, channel, username, or ID is required.")
    return result


class AppendOnlyState:
    """Efficient resumable state backed by one JSON record per transition."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            with self.path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    key = record.get("key")
                    if isinstance(key, str):
                        self._records[key] = record
        except (OSError, json.JSONDecodeError) as exc:
            LOGGER.warning("Could not fully read %s, continuing with available state: %s", self.path, exc)

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            value = self._records.get(key)
            return dict(value) if value else None

    def append(self, key: str, status: str, target: str, **extra: Any) -> None:
        record: dict[str, Any] = {
            "key": key,
            "status": status,
            "target": target,
            "time": utc_now(),
            **extra,
        }
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
            self._records[key] = record


class JsonlWriter:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, record: Mapping[str, Any]) -> None:
        line = json.dumps(dict(record), ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()


@dataclass(frozen=True)
class Resource:
    source: str
    target_relative: str
    kind: str
    entity_id: str
    message_id: str
    download: bool = True


class DownloadManager:
    def __init__(self, root: Path, workers: int, client: Any) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.state = AppendOnlyState(root / "download-state.jsonl")
        self.manifest = JsonlWriter(root / "manifest.jsonl")
        self.links = JsonlWriter(root / "links.jsonl")
        self.client = client
        self.semaphore = asyncio.Semaphore(workers)
        self._claimed: set[str] = set()
        self._claimed_targets: dict[str, str] = {}
        self._lock = asyncio.Lock()
        self._pending: list[asyncio.Task[None]] = []
        self._max_pending = workers * 4
        self.downloaded = 0
        self.skipped = 0
        self.failed = 0

    async def submit(self, resource: Resource, extra: Mapping[str, Any], message: Any | None = None) -> None:
        key = hashlib.sha256(resource.source.encode("utf-8")).hexdigest()
        target_path = self.root / resource.target_relative
        if resource.kind == "link":
            # Keep a complete link index, even when this source was already
            # downloaded in an earlier run.
            self.links.append({**extra, "url": resource.source, "target": resource.target_relative})
            if not resource.download:
                self.manifest.append({**extra, "status": "recorded", "target": resource.target_relative})
                return
        state = self.state.get(key)
        if state and state.get("status") == "complete":
            previous = state_target_path(self.root, state.get("target"), resource.target_relative)
            if previous.is_file() and previous.stat().st_size > 0:
                self.skipped += 1
                self.manifest.append({**extra, "status": "skipped", "target": str(previous.relative_to(self.root.resolve()))})
                return
        if target_path.is_file() and target_path.stat().st_size > 0 and not state:
            self.state.append(key, "complete", resource.target_relative, kind=resource.kind, size=target_path.stat().st_size)
            self.skipped += 1
            self.manifest.append({**extra, "status": "skipped", "target": resource.target_relative})
            return
        async with self._lock:
            if key in self._claimed:
                self.skipped += 1
                self.manifest.append({
                    **extra,
                    "status": "duplicate",
                    "target": self._claimed_targets[key],
                })
                return
            self._claimed.add(key)
            self._claimed_targets[key] = resource.target_relative
        self.manifest.append({**extra, "status": "queued", "target": resource.target_relative})
        task = asyncio.create_task(self._run(resource, key, target_path, extra, message))
        self._pending.append(task)
        if len(self._pending) >= self._max_pending:  # bounded task list, not a concurrency control
            await self.drain()

    async def _run(
        self,
        resource: Resource,
        key: str,
        target_path: Path,
        extra: Mapping[str, Any],
        message: Any | None,
    ) -> None:
        async with self.semaphore:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if target_path.is_file() and target_path.stat().st_size > 0:
                self.state.append(key, "complete", resource.target_relative, kind=resource.kind, size=target_path.stat().st_size)
                self.skipped += 1
                self.manifest.append({**extra, "status": "skipped", "target": resource.target_relative})
                return
            temp_path = target_path.with_name(
                f".{target_path.name}.part-{os.getpid()}-{id(asyncio.current_task())}"
            )
            try:
                if resource.kind == "telegram-media":
                    if message is None:
                        raise FetchError("media message was not retained")
                    await self._download_media(message, temp_path)
                else:
                    await asyncio.to_thread(download_http_url, resource.source, temp_path)
                os.replace(temp_path, target_path)
                size = target_path.stat().st_size
                self.state.append(key, "complete", resource.target_relative, kind=resource.kind, size=size)
                self.manifest.append({**extra, "status": "complete", "target": resource.target_relative, "size": size})
                self.downloaded += 1
                LOGGER.info("Downloaded %s (%d bytes)", target_path, size)
            except Exception as exc:  # noqa: BLE001 - one item must not abort a chat
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                self.state.append(key, "failed", resource.target_relative, kind=resource.kind, error=str(exc))
                self.manifest.append({**extra, "status": "failed", "target": resource.target_relative, "error": str(exc)})
                self.failed += 1
                LOGGER.error("Failed to download %s: %s", resource.source, exc)

    async def _download_media(self, message: Any, temp_path: Path) -> None:
        for attempt in range(4):
            try:
                result = await self.client.download_media(message, file=str(temp_path))
                if result is None:
                    raise FetchError("Telegram returned no downloadable media")
                result_path = Path(result) if isinstance(result, str) else temp_path
                if result_path != temp_path and result_path.exists():
                    os.replace(result_path, temp_path)
                if not temp_path.is_file() or temp_path.stat().st_size == 0:
                    raise FetchError("Telegram returned an empty media file")
                return
            except FloodWaitError as exc:
                if attempt == 3:
                    raise
                delay = max(int(getattr(exc, "seconds", 60)), 1)
                LOGGER.warning("Telegram flood wait for %ds, sleeping before retry", delay)
                await asyncio.sleep(delay)
            except RPCError:
                raise
            except (OSError, asyncio.TimeoutError) as exc:
                if attempt == 3:
                    raise
                delay = min(2.0**attempt, 30.0)
                LOGGER.warning("Telegram media download failed (%s), retrying in %.1fs", exc, delay)
                await asyncio.sleep(delay)

    async def drain(self) -> None:
        if not self._pending:
            return
        pending, self._pending = self._pending, []
        results = await asyncio.gather(*pending, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                # _run records expected item errors. This covers cancellation
                # and unexpected task failures without stopping other items.
                self.failed += 1
                LOGGER.error("Unexpected download worker failure: %s", result)

    async def close(self) -> None:
        await self.drain()


def download_http_url(url: str, temp_path: Path) -> None:
    for attempt in range(4):
        request = Request(url, headers={"User-Agent": "telegram-api-fetch/1.0", "Accept": "*/*"}, method="GET")
        try:
            with urlopen(request, timeout=DEFAULT_TIMEOUT) as response:
                temp_path.parent.mkdir(parents=True, exist_ok=True)
                with temp_path.open("wb") as output:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            if not temp_path.is_file() or temp_path.stat().st_size == 0:
                raise FetchError("server returned an empty file")
            return
        except HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 3:
                raise
            retry_after = exc.headers.get("Retry-After")
            try:
                delay = float(retry_after) if retry_after else 2.0**attempt
            except ValueError:
                delay = 2.0**attempt
            delay = min(max(delay, 1.0), 60.0)
            LOGGER.warning("Link server returned HTTP %s, retrying in %.1fs", exc.code, delay)
            time.sleep(delay)
        except (URLError, TimeoutError, OSError) as exc:
            if attempt == 3:
                raise
            delay = min(2.0**attempt, 30.0)
            LOGGER.warning("Link download failed (%s), retrying in %.1fs", exc, delay)
            time.sleep(delay)


def get_entity_slug(entity: Any, fallback: str) -> str:
    title = getattr(entity, "title", None)
    if not title:
        first_name = getattr(entity, "first_name", None)
        last_name = getattr(entity, "last_name", None)
        title = " ".join(part for part in (first_name, last_name) if part)
    if not title:
        title = getattr(entity, "username", None)
    return safe_name(str(title or fallback), fallback=fallback)


def get_media_filename(message: Any) -> str:
    try:
        file_info = getattr(message, "file", None)
        name = getattr(file_info, "name", None)
        extension = getattr(file_info, "ext", None) or ".bin"
    except Exception:  # noqa: BLE001 - malformed media should still be named safely
        name = None
        extension = ".bin"
    if not name:
        name = f"message_{getattr(message, 'id', 'unknown')}{extension}"
    return safe_name(str(name), fallback=f"message_{getattr(message, 'id', 'unknown')}.bin")


def has_downloadable_media(message: Any) -> bool:
    if getattr(message, "media", None) is None:
        return False
    try:
        return getattr(message, "file", None) is not None
    except Exception:  # noqa: BLE001 - malformed media should be skipped safely
        return False


def make_resources(
    message: Any,
    entity_id: str,
    slug: str,
    download_links: bool,
) -> list[Resource]:
    message_id = str(getattr(message, "id", "unknown"))
    resources: list[Resource] = []
    # Message.file is populated for downloadable photos/documents. Web-page
    # previews have media objects too, but are links rather than chat files.
    if has_downloadable_media(message):
        filename = get_media_filename(message)
        relative = str(Path(slug) / "attachments" / f"{message_id}_{filename}")
        resources.append(Resource(
            f"telegram-media://{entity_id}/{message_id}",
            relative,
            "telegram-media",
            entity_id,
            message_id,
        ))
    for url in extract_urls(message):
        filename = extract_filename_from_url(url)
        relative = str(Path(slug) / "links" / f"{message_id}_{filename}")
        resources.append(Resource(url, relative, "link", entity_id, message_id, download_links))
    return resources


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-id", type=int, help="Telegram application ID from my.telegram.org.")
    parser.add_argument("--api-hash", help="Telegram application hash from my.telegram.org.")
    parser.add_argument("--auth", choices=("user", "bot"), help="Authentication mode. Defaults to interactive user mode.")
    parser.add_argument("--phone", help="Phone number for user authentication, in international format.")
    parser.add_argument("--bot-token", help="Bot token. Prefer prompting or an environment variable.")
    parser.add_argument("--bot-token-env", default="TELEGRAM_BOT_TOKEN", help="Environment variable containing a bot token.")
    parser.add_argument("--session", type=Path, help="Telethon session path. Defaults to ./telegram-api-fetch.session.")
    parser.add_argument("--entity", "--entities", dest="entities", action="append", help="Chat ID, @username, or public chat link. Repeat or comma-separate.")
    parser.add_argument("--output", type=Path, help="Output directory. Defaults to the current directory interactively.")
    links = parser.add_mutually_exclusive_group()
    links.add_argument("--download-links", dest="download_links", action="store_true", help="Download HTTP(S) links found in messages.")
    links.add_argument("--no-download-links", dest="download_links", action="store_false", help="Record links without downloading them.")
    parser.set_defaults(download_links=None)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help=f"Concurrent downloads (default: {DEFAULT_WORKERS}).")
    parser.add_argument("--limit", type=int, help="Maximum messages per entity. Omit to fetch all available messages.")
    parser.add_argument("--min-id", type=int, help="Only fetch messages with IDs greater than this value.")
    parser.add_argument("--max-id", type=int, help="Only fetch messages with IDs less than this value.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    return parser


def configure_from_args(args: argparse.Namespace) -> dict[str, Any]:
    api_id = args.api_id
    if api_id is None:
        api_id = int(prompt_text("Telegram API ID"))
    if api_id <= 0:
        raise FetchError("Telegram API ID must be positive.")
    api_hash = args.api_hash or prompt_secret("Telegram API hash")
    if not api_hash:
        raise FetchError("Telegram API hash is required.")

    auth = args.auth or prompt_text("Authentication mode (user or bot)", "user").lower()
    if auth not in {"user", "bot"}:
        raise FetchError("Authentication mode must be user or bot.")
    phone = args.phone
    bot_token = args.bot_token or os.environ.get(args.bot_token_env)
    if auth == "user":
        phone = phone or prompt_text("Telegram phone number (international format)")
        if not phone:
            raise FetchError("A phone number is required for user authentication.")
    else:
        if not bot_token:
            bot_token = prompt_secret("Telegram bot token")
        if not bot_token:
            raise FetchError("A bot token is required for bot authentication.")

    raw_entities = args.entities
    if not raw_entities:
        raw_entities = [prompt_text("Telegram group/channel ID(s) or @username(s), comma-separated")]
    entities = parse_entities(raw_entities)

    output = args.output
    if output is None:
        output = Path(prompt_text("Download directory", "."))
    output = output.expanduser().resolve()

    session = args.session
    if session is None:
        session = Path("./telegram-api-fetch.session")
    session = session.expanduser().resolve()
    if args.workers < 1:
        raise FetchError("--workers must be at least 1.")
    if args.limit is not None and args.limit < 1:
        raise FetchError("--limit must be at least 1.")
    if args.min_id is not None and args.min_id < 0:
        raise FetchError("--min-id cannot be negative.")
    if args.max_id is not None and args.max_id < 0:
        raise FetchError("--max-id cannot be negative.")
    if args.min_id is not None and args.max_id is not None and args.min_id >= args.max_id:
        raise FetchError("--min-id must be less than --max-id.")
    download_links = args.download_links
    if download_links is None:
        download_links = prompt_yes_no("Download HTTP(S) links found in messages", True)
    return {
        "api_id": api_id,
        "api_hash": api_hash,
        "auth": auth,
        "phone": phone,
        "bot_token": bot_token,
        "entities": entities,
        "output": output,
        "session": session,
        "download_links": bool(download_links),
    }


async def resolve_entity(client: Any, value: str) -> Any:
    candidate: Any = int(value) if re.fullmatch(r"-?\d+", value) else value
    return await client.get_entity(candidate)


async def process_entity(
    client: Any,
    entity_spec: str,
    config: Mapping[str, Any],
    manager: DownloadManager,
) -> int:
    try:
        entity = await resolve_entity(client, entity_spec)
    except Exception as exc:  # Telethon has several entity-resolution exception types
        LOGGER.error("Could not resolve Telegram entity %s: %s", entity_spec, exc)
        return 0
    entity_id = str(getattr(entity, "id", entity_spec))
    slug = get_entity_slug(entity, f"chat-{entity_id}")
    LOGGER.info("Reading Telegram entity %s (%s)", entity_spec, slug)
    inspected = 0
    try:
        async for message in client.iter_messages(
            entity,
            limit=config.get("limit"),
            min_id=config.get("min_id"),
            max_id=config.get("max_id"),
        ):
            resources = make_resources(message, entity_id, slug, bool(config["download_links"]))
            for resource in resources:
                await manager.submit(
                    resource,
                    {
                        "entity_id": entity_id,
                        "entity": slug,
                        "message_id": resource.message_id,
                        "kind": resource.kind,
                        "source_sha256": hashlib.sha256(resource.source.encode("utf-8")).hexdigest(),
                    },
                    message if resource.kind == "telegram-media" else None,
                )
            inspected += 1
            if inspected % 100 == 0:
                await manager.drain()
                LOGGER.info("%s: inspected %d messages", slug, inspected)
        await manager.drain()
    except (RPCError, OSError, asyncio.TimeoutError) as exc:
        LOGGER.error("Could not finish Telegram entity %s after %d messages: %s", entity_spec, inspected, exc)
    LOGGER.info("Finished %s: inspected %d messages", slug, inspected)
    return inspected


async def run_async(config: Mapping[str, Any], workers: int) -> int:
    if TelegramClient is None:
        raise FetchError("Telethon is required. Install it with: python3 -m pip install --upgrade telethon")
    output: Path = config["output"]
    output.mkdir(parents=True, exist_ok=True)
    session: Path = config["session"]
    session.parent.mkdir(parents=True, exist_ok=True)
    client = TelegramClient(
        str(session),
        int(config["api_id"]),
        str(config["api_hash"]),
        request_retries=5,
        connection_retries=5,
        retry_delay=2,
        flood_sleep_threshold=60,
        auto_reconnect=True,
    )
    manager: DownloadManager | None = None
    try:
        if config["auth"] == "bot":
            await client.start(bot_token=str(config["bot_token"]))
        else:
            await client.start(phone=str(config["phone"]))
        try:
            session.chmod(0o600)
        except OSError:
            LOGGER.debug("Could not set restrictive permissions on %s", session)
        manager = DownloadManager(output, workers, client)
        total = 0
        for entity_spec in config["entities"]:
            total += await process_entity(client, entity_spec, config, manager)
        await manager.close()
        LOGGER.info(
            "Finished. Messages=%d downloaded=%d skipped=%d failed=%d output=%s",
            total,
            manager.downloaded,
            manager.skipped,
            manager.failed,
            output,
        )
        return 1 if manager.failed else 0
    finally:
        if manager is not None:
            await manager.close()
        await client.disconnect()


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    try:
        config = configure_from_args(args)
        return asyncio.run(run_async(config, args.workers))
    except (FetchError, ValueError, EOFError, KeyboardInterrupt) as exc:
        if isinstance(exc, KeyboardInterrupt):
            LOGGER.error("Interrupted. Completed downloads remain resumable.")
        else:
            LOGGER.error("%s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
