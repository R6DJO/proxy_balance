#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Балансировщик нагрузки между несколькими HTTP-прокси.

Слушает один порт и раскидывает входящие запросы по списку апстримов.
Список апстримов и остальные параметры задаются в TOML-конфиге
(balancer.toml рядом с balancer.py, путь — ключом --config) или ключами
командной строки; приоритет: командная строка > конфиг > значения по умолчанию.

Стратегии балансировки (--strategy):
  * round-robin       — по кругу: каждый запрос на следующий апстрим;
  * least-connections — на апстрим с минимальным числом активных запросов;
  * ip-hash           — согласованное хеширование по IP клиента: один клиент
                        всегда попадает на один апстрим (sticky sessions);
  * ip-hash-lc        — (по умолчанию) то же, что ip-hash, но закреплённый
                        апстрим отпускается, пока нагрузка не выровняется:
                        «жирное» соединение, занявшее канал, или перевес
                        по активным запросам уводят новые запросы на
                        другой апстрим (--hash-overflow,
                        --hash-bandwidth-overflow).

Поддерживает два сценария использования одновременно:
  1. Балансировщик как прокси: клиент шлёт запросы в absolute-form
     (GET http://site/path HTTP/1.1) и CONNECT (для HTTPS-туннелей).
  2. Балансировщик как обратный прокси (reverse proxy): клиент шлёт
     обычные запросы (GET /path HTTP/1.1) прямо на адрес балансировщика.

Дополнительно:
  * периодическая проверка живости апстримов (запрос OPTIONS *);
  * мёртвый апстрим исключается из ротации, запрос уходит на живой;
  * при отказе апстрима на подключении запрос автоматически
    повторяется на следующем апстриме;
  * статистика отдаётся по HTTP на отдельном порту (по умолчанию 3132).

Используется только стандартная библиотека Python — внешних зависимостей нет.
"""
from __future__ import annotations

import argparse
import asyncio
import bisect
import contextlib
import hashlib
import json
import logging
import os
import signal
import ssl
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None  # type: ignore[assignment]

LOG = logging.getLogger("balancer")

CHUNK_SIZE = 64 * 1024          # размер блока при копировании тел
MAX_HEAD_SIZE = 64 * 1024       # максимум на стартовую строку + заголовки
MAX_HEADER_LINES = 200          # максимум строк заголовков

DEFAULT_UPSTREAMS = [
    "http://proxy1.example:3130",
    "http://proxy2.example:3130",
]

STRATEGIES = ["round-robin", "least-connections", "ip-hash", "ip-hash-lc"]
LOG_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR"]

# Встроенные значения по умолчанию: используются, если параметр не задан
# ни ключом командной строки, ни конфигом. Ключи совпадают с --именами аргументов.
SETTINGS_DEFAULTS: dict[str, object] = {
    "listen": "0.0.0.0",
    "port": 3131,
    "stats_port": 3132,
    "upstreams": list(DEFAULT_UPSTREAMS),
    "strategy": "ip-hash-lc",
    "hash_overflow": 1,
    "hash_bandwidth_overflow": 64.0,
    "load_interval": 1.0,
    "load_window": 5.0,
    "connect_timeout": 10.0,
    "head_timeout": 60.0,
    "idle_timeout": 120.0,
    "health_interval": 5.0,
    "health_timeout": 5.0,
    "log_level": "INFO",
}

# Конфиг по умолчанию ищется рядом со скриптом.
DEFAULT_CONFIG_NAME = "balancer.toml"

class HeadTooLarge(Exception):
    """Заголовки запроса превысили допустимый размер."""


class MalformedRequest(Exception):
    """Некорректный HTTP-запрос."""


class IncompleteBody(Exception):
    """Тело сообщения оборвалось раньше объявленной длины."""


class ClientGone(Exception):
    """Клиент закрыл соединение в процессе передачи запроса."""


class RelayError(Exception):
    """Ошибка при обмене с апстримом.

    sent_to_client=True — клиенту уже отправлены байты ответа,
    повторить запрос на другом апстриме уже нельзя.
    """

    def __init__(self, message: str, sent_to_client: bool = False):
        super().__init__(message)
        self.sent_to_client = sent_to_client


_PUMP_ERRORS = (IncompleteBody, asyncio.IncompleteReadError, ConnectionError, OSError)


# ---------------------------------------------------------------------------
# Апстримы и пул
# ---------------------------------------------------------------------------

@dataclass
class Upstream:
    url: str
    host: str
    port: int
    ssl_context: ssl.SSLContext | None = None
    healthy: bool = True
    requests: int = 0
    errors: int = 0
    active: int = 0  # запросов в работе прямо сейчас (для least-connections)
    bytes_total: int = 0  # всего байт прошло через апстрим (тела + туннели)
    last_sampled_bytes: int = 0  # байт на момент прошлого замера
    rate_samples: deque = field(default_factory=deque)  # (время, дельта байт)
    latency_sum: float = 0.0
    last_error: str | None = None
    last_check: float | None = None
    last_check_ok: bool | None = None

    @property
    def average_latency(self) -> float:
        return self.latency_sum / self.requests if self.requests else 0.0

    def snapshot(self) -> dict:
        return {
            "url": self.url,
            "healthy": self.healthy,
            "requests": self.requests,
            "errors": self.errors,
            "active": self.active,
            "average_latency_ms": round(self.average_latency * 1000, 1),
            "last_error": self.last_error,
            "last_check_ok": self.last_check_ok,
            "last_check": (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.last_check))
                if self.last_check else None
            ),
        }


def parse_upstream(spec: str) -> Upstream:
    """Разбирает адрес апстрима: 'http://host:port', 'host:port' или 'host'."""
    text = spec.strip()
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"некорректный адрес апстрима: {spec!r} ({exc})") from exc
    if not host:
        raise argparse.ArgumentTypeError(f"не удалось разобрать адрес: {spec!r}")
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    ctx = ssl.create_default_context() if parts.scheme == "https" else None
    return Upstream(url=text, host=host, port=port, ssl_context=ctx)


def upstream_rate(upstream: Upstream, now: float, window: float) -> float:
    """Средняя пропускная способность апстрима (байт/с) за окно window секунд."""
    if window <= 0 or not upstream.rate_samples:
        return 0.0
    total = sum(delta for ts, delta in upstream.rate_samples if ts >= now - window)
    return total / window


class HashRing:
    """Кольцо согласованного хеширования для стратегии ip-hash.

    Каждый апстрим представлен VNODES виртуальными узлами — ключи ложатся
    равномернее. Обход кольца от позиции ключа даёт порядок апстримов:
    первый — основной, остальные — запасные на случай отказа. При выпадении
    апстрима привязка остальных ключей почти не меняется.
    """

    VNODES = 160

    def __init__(self, upstreams: list[Upstream]):
        points: list[tuple[int, Upstream]] = []
        for upstream in upstreams:
            for vnode in range(self.VNODES):
                points.append((self._hash(f"{upstream.url}#{vnode}"), upstream))
        points.sort(key=lambda point: point[0])
        self._points = points
        self._hashes = [point[0] for point in points]

    @staticmethod
    def _hash(key: str) -> int:
        # md5 стабилен между запусками (в отличие от встроенного hash())
        return int(hashlib.md5(key.encode("utf-8")).hexdigest(), 16)

    def order(self, key: str) -> list[Upstream]:
        """Апстримы в порядке обхода кольца от позиции ключа (без дублей)."""
        if not self._points:
            return []
        index = bisect.bisect_left(self._hashes, self._hash(key))
        order: list[Upstream] = []
        seen: set[int] = set()
        total = len(self._points)
        for step in range(total):
            _, upstream = self._points[(index + step) % total]
            if id(upstream) not in seen:
                seen.add(id(upstream))
                order.append(upstream)
        return order


class Pool:
    """Список апстримов + выборка по выбранной стратегии балансировки."""

    def __init__(self, upstreams: list[Upstream], strategy: str = "ip-hash-lc",
                 hash_overflow: int = 1, hash_bandwidth_overflow: float = 64.0,
                 load_window: float = 5.0):
        self.upstreams = upstreams
        self.strategy = strategy
        self.hash_overflow = hash_overflow
        self.hash_bandwidth_overflow = hash_bandwidth_overflow  # КБ/с
        self.load_window = load_window
        self._counter = 0
        self._ring = (HashRing(upstreams)
                      if strategy in ("ip-hash", "ip-hash-lc") else None)

    def candidates(self) -> list[Upstream]:
        healthy = [u for u in self.upstreams if u.healthy]
        # Если живых нет — оптимистично пробуем все (вдруг health-проверка отстаёт).
        return healthy or list(self.upstreams)

    def pick_sequence(self, client_ip: str) -> list[Upstream]:
        """Порядок попыток для одного запроса.

        Первый апстрим — выбор по стратегии, остальные — запасные на случай,
        если основной не примет соединение.
        """
        candidates = self.candidates()
        if self.strategy in ("ip-hash", "ip-hash-lc"):
            order = self._ring.order(client_ip)
            healthy_ids = {id(u) for u in candidates}
            primary = next((u for u in order if id(u) in healthy_ids), order[0])
            if self.strategy == "ip-hash-lc":
                primary = self._shift_if_loaded(primary, candidates, order,
                                                healthy_ids)
            return [primary] + [u for u in order if u is not primary]
        if self.strategy == "least-connections":
            rotated = self._rotate(candidates)
            min_active = min(u.active for u in rotated)
            best = next(u for u in rotated if u.active == min_active)
            return [best] + [u for u in rotated if u is not best]
        # round-robin
        return self._rotate(candidates)

    def _rotate(self, candidates: list[Upstream]) -> list[Upstream]:
        """Сдвигает список на шаг по счётчику (чередование и порядок ретрая)."""
        start = self._counter % len(candidates)
        self._counter += 1
        return candidates[start:] + candidates[:start]

    def _shift_if_loaded(self, primary: Upstream, candidates: list[Upstream],
                         order: list[Upstream], healthy_ids: set[int]) -> Upstream:
        """ip-hash-lc: перелив с перегруженного закреплённого апстрима.

        Закреплённый апстрим держим, пока нагрузка не выровнялась не в его
        пользу. Перелив срабатывает по любому из двух признаков:
          1. активных запросов на нём больше минимума по пулу начиная с
             hash_overflow;
          2. его канал занят сильнее минимального по пулу начиная с
             hash_bandwidth_overflow КБ/с (скользящее окно load_window) —
             это и есть «жирное соединение занимает канал».
        В обоих случаях запрос уходит на наименее загруженный по
        сработавшему признаку (среди равных — первый по кольцу клиента).
        """
        now = time.monotonic()
        active_loads = {id(u): u.active for u in candidates}
        rates = {id(u): upstream_rate(u, now, self.load_window)
                 for u in candidates}
        min_active = min(active_loads.values())
        min_rate = min(rates.values())
        if primary.active - min_active >= self.hash_overflow:
            metric, target_value = active_loads, min_active
        elif (rates[id(primary)] - min_rate
                >= self.hash_bandwidth_overflow * 1024):
            metric, target_value = rates, min_rate
        else:
            return primary
        target = next((u for u in order
                       if id(u) in healthy_ids
                       and metric[id(u)] == target_value), None)
        return primary if target is None else target

    def mark_down(self, upstream: Upstream, reason: str) -> None:
        if upstream.healthy:
            LOG.warning("апстрим %s помечен как недоступный (%s)",
                        upstream.url, reason)
        upstream.healthy = False
        upstream.last_error = reason

    def mark_up(self, upstream: Upstream) -> None:
        if not upstream.healthy:
            LOG.info("апстрим %s снова доступен", upstream.url)
        upstream.healthy = True
        upstream.last_error = None


# ---------------------------------------------------------------------------
# Разбор HTTP
# ---------------------------------------------------------------------------

def parse_headers(lines: list[bytes]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if b":" not in line:
            continue
        name, _, value = line.partition(b":")
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return headers


def parse_head(lines: list[bytes]) -> tuple[str, str, str, dict[str, str]]:
    """Стартовая строка + заголовки -> (метод, цель, версия, заголовки)."""
    request_line = lines[0].decode("latin-1").strip()
    parts = request_line.split()
    if len(parts) < 2:
        raise MalformedRequest(f"некорректная стартовая строка: {request_line!r}")
    method, target = parts[0], parts[1]
    version = parts[2] if len(parts) > 2 else "HTTP/1.0"
    return method, target, version, parse_headers(lines[1:-1])


def parse_status(line: bytes) -> int:
    parts = line.decode("latin-1").split()
    try:
        return int(parts[1])
    except (IndexError, ValueError):
        return 0


def request_framing(method: str, headers: dict[str, str]):
    """Определяет способ передачи тела запроса.

    Возвращает: 'chunked' | ('length', n) | 'eof' | None.
    """
    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        return "chunked"
    content_length = headers.get("content-length")
    if content_length is not None:
        try:
            size = int(content_length.strip())
        except ValueError:
            raise MalformedRequest(f"некорректный Content-Length: {content_length!r}")
        return ("length", size) if size > 0 else None
    if method.upper() in ("POST", "PUT", "PATCH"):
        return "eof"  # редкий случай: тело до закрытия соединения
    return None


# ---------------------------------------------------------------------------
# Копирование потоков
# ---------------------------------------------------------------------------

async def pump_exact(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                     size: int, counter: Upstream | None = None) -> None:
    """Копирует ровно size байт (стриминг, без буферизации всего тела)."""
    received = 0
    while received < size:
        data = await reader.read(min(CHUNK_SIZE, size - received))
        if not data:
            raise IncompleteBody(f"тело оборвалось на {received} из {size} байт")
        writer.write(data)
        await writer.drain()
        received += len(data)
        if counter is not None:
            counter.bytes_total += len(data)


async def pump_chunked(reader: asyncio.StreamReader,
                       writer: asyncio.StreamWriter,
                       counter: Upstream | None = None) -> None:
    """Копирует chunked-тело, сохраняя исходную фрагментацию."""
    while True:
        line = await reader.readline()
        if not line:
            raise IncompleteBody("chunked-поток оборвался на заголовке чанка")
        writer.write(line)
        await writer.drain()
        size_field = line.split(b";")[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError as exc:
            raise IncompleteBody(f"некорректный размер чанка: {size_field!r}") from exc
        if size == 0:
            # хвостовые заголовки (опциональные) до пустой строки
            while True:
                tail = await reader.readline()
                writer.write(tail)
                await writer.drain()
                if not tail or tail in (b"\r\n", b"\n"):
                    return
        await pump_exact(reader, writer, size, counter)
        try:
            crlf = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            raise IncompleteBody("после данных чанка нет CRLF") from exc
        writer.write(crlf)
        await writer.drain()


async def pump_until_eof(reader: asyncio.StreamReader,
                         writer: asyncio.StreamWriter,
                         counter: Upstream | None = None) -> None:
    """Копирует до закрытия соединения (HTTP/1.0 без Content-Length)."""
    while True:
        data = await reader.read(CHUNK_SIZE)
        if not data:
            return
        writer.write(data)
        await writer.drain()
        if counter is not None:
            counter.bytes_total += len(data)


# ---------------------------------------------------------------------------
# Балансировщик
# ---------------------------------------------------------------------------

@dataclass
class Stats:
    started: float = field(default_factory=time.time)
    requests: int = 0
    connects: int = 0
    errors: int = 0
    active_connections: int = 0


class Balancer:
    def __init__(self, args: argparse.Namespace):
        self.pool = Pool([parse_upstream(s) for s in args.upstreams],
                         strategy=args.strategy,
                         hash_overflow=args.hash_overflow,
                         hash_bandwidth_overflow=args.hash_bandwidth_overflow,
                         load_window=args.load_window)
        self.stats = Stats()
        self.listen_host = args.listen
        self.port = args.port
        self.stats_port = args.stats_port
        self.connect_timeout = args.connect_timeout
        self.head_timeout = args.head_timeout
        self.idle_timeout = args.idle_timeout
        self.health_interval = args.health_interval
        self.health_timeout = args.health_timeout
        self.load_interval = args.load_interval
        self.load_window = args.load_window

    # -- обслуживание клиента ------------------------------------------------

    async def handle_client(self, reader: asyncio.StreamReader,
                            writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if peer else "?"
        peer_ip = peer[0] if peer else ""
        self.stats.active_connections += 1
        try:
            while True:
                # Ожидаем следующий запрос (keep-alive: на одном соединении
                # может прийти несколько запросов, и каждый уйдёт на свой
                # апстрим — балансировка именно по запросам).
                try:
                    head = await asyncio.wait_for(self.read_head(reader),
                                                  self.idle_timeout)
                except asyncio.TimeoutError:
                    LOG.debug("закрываю простаивающее соединение с %s", peer_str)
                    break
                except HeadTooLarge:
                    await self.send_simple(writer, 431, "Request Header Fields Too Large")
                    break
                if head is None:
                    break  # клиент закрыл соединение
                raw_head, lines = head
                try:
                    method, target, version, headers = parse_head(lines)
                except MalformedRequest as exc:
                    LOG.debug("некорректный запрос от %s: %s", peer_str, exc)
                    await self.send_simple(writer, 400, "Bad Request")
                    break

                if method.upper() == "CONNECT":
                    await self.handle_connect(reader, writer, target,
                                              peer_str, peer_ip)
                    return

                upstream = await self.dispatch_request(
                    reader, writer, raw_head, method, target, headers,
                    peer_str, peer_ip)
                if upstream is None:
                    break  # ошибка уже обработана/отправлена

                connection = headers.get("connection", "").lower()
                if "close" in connection or (
                        version.upper() == "HTTP/1.0"
                        and "keep-alive" not in connection):
                    break
        except (ConnectionError, OSError) as exc:
            LOG.debug("соединение с %s закрыто: %s", peer_str, exc)
        finally:
            self.stats.active_connections -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def read_head(self, reader: asyncio.StreamReader):
        """Читает стартовую строку и заголовки до пустой строки.

        Возвращает (исходные_байты, список_строк) либо None при чистом EOF.
        """
        lines: list[bytes] = []
        total = 0
        while True:
            line = await reader.readline()
            if not line:
                if lines:
                    raise MalformedRequest("заголовки обрываются на полуслове")
                return None
            total += len(line)
            if total > MAX_HEAD_SIZE or len(lines) > MAX_HEADER_LINES:
                raise HeadTooLarge
            lines.append(line)
            if line in (b"\r\n", b"\n"):
                break
        return b"".join(lines), lines

    # -- перекладывание запроса ---------------------------------------------

    async def dispatch_request(self, reader, writer, raw_head: bytes,
                               method: str, target: str,
                               headers: dict[str, str],
                               peer_str: str, client_ip: str) -> Upstream | None:
        sequence = self.pool.pick_sequence(client_ip)
        last_reason = "все апстримы недоступны"
        for upstream in sequence:
            started = time.monotonic()
            try:
                ureader, uwriter = await asyncio.wait_for(
                    asyncio.open_connection(upstream.host, upstream.port,
                                            ssl=upstream.ssl_context),
                    self.connect_timeout)
            except Exception as exc:  # OSError, таймаут, ssl-ошибка...
                upstream.errors += 1
                self.pool.mark_down(upstream, f"не подключился: {exc}")
                last_reason = f"{upstream.url} — {exc}"
                LOG.debug("апстрим %s: ошибка подключения: %s", upstream.url, exc)
                continue

            upstream.active += 1
            try:
                status = await self.relay_request(
                    reader, writer, ureader, uwriter,
                    raw_head, method, target, headers, upstream)
            except ClientGone as exc:
                LOG.debug("клиент %s оборвал запрос: %s", peer_str, exc)
                return None
            except RelayError as exc:
                upstream.errors += 1
                if exc.sent_to_client:
                    LOG.warning("апстрим %s оборвал передачу: %s",
                                upstream.url, exc)
                    return None
                self.pool.mark_down(upstream, str(exc))
                last_reason = f"{upstream.url} — {exc}"
                LOG.debug("апстрим %s: %s, пробуем следующий", upstream.url, exc)
                continue
            finally:
                upstream.active -= 1
                # Соединение с апстримом закрываем после каждого ответа:
                # следующий запрос может уйти на другой апстрим.
                uwriter.close()
                with contextlib.suppress(Exception):
                    await uwriter.wait_closed()

            elapsed = time.monotonic() - started
            upstream.requests += 1
            upstream.latency_sum += elapsed
            self.stats.requests += 1
            LOG.info("%s %s -> %s | %s | %.0f мс",
                     peer_str, f"{method} {target}", upstream.url,
                     status, elapsed * 1000)
            return upstream

        self.stats.errors += 1
        await self.send_simple(writer, 502, "Bad Gateway")
        LOG.warning("не удалось проксировать %s %s: %s", method, target, last_reason)
        return None

    async def relay_request(self, reader, writer, ureader, uwriter,
                            raw_head: bytes, method: str, target: str,
                            headers: dict[str, str],
                            upstream: Upstream) -> int:
        """Перекладывает один запрос целиком. Возвращает код статуса ответа."""
        # 1) Заголовки запроса — апстриму как есть (absolute-form сохраняет
        #    исходную цель, поэтому цепочка прокси работает корректно).
        uwriter.write(raw_head)
        await uwriter.drain()

        # 2) Тело запроса — стримом.
        framing = request_framing(method, headers)
        try:
            if framing == "chunked":
                await pump_chunked(reader, uwriter, counter=upstream)
            elif isinstance(framing, tuple):
                await pump_exact(reader, uwriter, framing[1], counter=upstream)
            elif framing == "eof":
                await pump_until_eof(reader, uwriter, counter=upstream)
        except _PUMP_ERRORS as exc:
            raise ClientGone(f"клиент оборвал тело запроса: {exc}") from exc

        # 3) Заголовки ответа.
        sent_to_client = False

        async def next_head() -> tuple[bytes, list[bytes]]:
            try:
                resp = await asyncio.wait_for(self.read_head(ureader),
                                              self.head_timeout)
            except asyncio.TimeoutError as exc:
                raise RelayError(
                    f"таймаут ожидания заголовков ответа ({self.head_timeout} с)",
                    sent_to_client=sent_to_client) from exc
            except (MalformedRequest, *_PUMP_ERRORS) as exc:
                raise RelayError(f"апстрим прислал кривые заголовки ответа: {exc}",
                                 sent_to_client=sent_to_client) from exc
            if resp is None:
                raise RelayError("апстрим закрыл соединение без ответа",
                                 sent_to_client=sent_to_client)
            return resp

        raw_resp, resp_lines = await next_head()
        writer.write(raw_resp)
        await writer.drain()
        sent_to_client = True
        status = parse_status(resp_lines[0])

        # Информационные ответы (100 Continue) перекладываем и ждём основной.
        while 100 <= status < 200:
            raw_resp, resp_lines = await next_head()
            writer.write(raw_resp)
            await writer.drain()
            status = parse_status(resp_lines[0])

        # 4) Тело ответа.
        rheaders = parse_headers(resp_lines[1:-1])
        body_expected = (
            status >= 200
            and status not in (204, 304)
            and method.upper() != "HEAD"
        )
        transfer_encoding = rheaders.get("transfer-encoding", "").lower()
        content_length = rheaders.get("content-length")
        try:
            if body_expected and "chunked" in transfer_encoding:
                await pump_chunked(ureader, writer, counter=upstream)
            elif body_expected and content_length is not None:
                await pump_exact(ureader, writer, int(content_length.strip()),
                                 counter=upstream)
            elif body_expected:
                # Ни длины, ни chunked (типично для HTTP/1.0): тело до EOF.
                await pump_until_eof(ureader, writer, counter=upstream)
        except _PUMP_ERRORS as exc:
            # Заголовки клиенту уже отправлены — ретрай невозможен.
            self.pool.mark_down(upstream, f" оборвал тело ответа: {exc}")
            raise RelayError(f"апстрим {upstream.url} оборвал тело ответа: {exc}",
                             sent_to_client=True) from exc
        return status

    # -- CONNECT-туннели ------------------------------------------------------

    async def handle_connect(self, reader, writer, target: str,
                             peer_str: str, client_ip: str) -> None:
        if ":" in target:
            host, _, port_text = target.rpartition(":")
        else:
            host, port_text = target, "443"
        if not host or not port_text.isdigit():
            await self.send_simple(writer, 400, "Bad Request")
            return

        sequence = self.pool.pick_sequence(client_ip)
        last_error_head: bytes | None = None
        for upstream in sequence:
            try:
                ureader, uwriter = await asyncio.wait_for(
                    asyncio.open_connection(upstream.host, upstream.port,
                                            ssl=upstream.ssl_context),
                    self.connect_timeout)
            except Exception as exc:
                upstream.errors += 1
                self.pool.mark_down(upstream, f"не подключился: {exc}")
                LOG.debug("CONNECT: апстрим %s недоступен: %s", upstream.url, exc)
                continue

            try:
                request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
                uwriter.write(request)
                await uwriter.drain()
                try:
                    resp = await asyncio.wait_for(self.read_head(ureader),
                                                  self.connect_timeout)
                except (asyncio.TimeoutError, MalformedRequest, *_PUMP_ERRORS) as exc:
                    raise RelayError(f"апстрим {upstream.url} не ответил на CONNECT: {exc}")
                if resp is None:
                    raise RelayError("апстрим закрыл соединение без ответа на CONNECT")
                raw_resp, resp_lines = resp
                status = parse_status(resp_lines[0])
                if status != 200:
                    # Апстрим жив, но отклонил туннель — пробуем следующий.
                    last_error_head = raw_resp
                    LOG.warning("апстрим %s отклонил CONNECT %s (статус %d)",
                                upstream.url, target, status)
                    continue
                writer.write(raw_resp)
                await writer.drain()
                LOG.info("CONNECT %s от %s -> %s", target, peer_str, upstream.url)
                self.stats.connects += 1
                upstream.active += 1  # туннель занимает соединение апстрима
                try:
                    await self.tunnel(upstream, reader, writer, ureader, uwriter)
                finally:
                    upstream.active -= 1
                return
            except RelayError as exc:
                LOG.debug("CONNECT через %s не удался: %s", upstream.url, exc)
                continue
            finally:
                uwriter.close()
                with contextlib.suppress(Exception):
                    await uwriter.wait_closed()

        if last_error_head is not None:
            # Все апстримы отклонили туннель — передаём клиенту последний ответ.
            with contextlib.suppress(ConnectionError, OSError):
                writer.write(last_error_head)
                await writer.drain()
        else:
            await self.send_simple(writer, 502, "Bad Gateway")
        LOG.warning("ни один апстрим не принял CONNECT %s", target)

    @staticmethod
    async def tunnel(upstream: Upstream, client_reader, client_writer,
                     upstream_reader, upstream_writer) -> None:
        """Двунаправленное побайтное копирование до конца туннеля."""

        async def copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await src.read(CHUNK_SIZE)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                    upstream.bytes_total += len(data)
            except (ConnectionError, OSError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    if dst.can_write_eof():
                        dst.write_eof()

        task_up = asyncio.create_task(copy(client_reader, upstream_writer))
        task_down = asyncio.create_task(copy(upstream_reader, client_writer))
        _, pending = await asyncio.wait([task_up, task_down],
                                        return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(task_up, task_down, return_exceptions=True)

    # -- служебное ------------------------------------------------------------

    async def send_simple(self, writer: asyncio.StreamWriter,
                          code: int, reason: str) -> None:
        body = f"{code} {reason}".encode("utf-8")
        head = (
            b"HTTP/1.1 %d %s\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Length: %d\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) % (code, reason.encode("utf-8"), len(body))
        try:
            writer.write(head + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def handle_stats(self, reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self.read_head(reader), 5)
        body = json.dumps(self.stats_snapshot(), ensure_ascii=False,
                          indent=2).encode("utf-8")
        head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json; charset=utf-8\r\n"
            b"Content-Length: %d\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        ) % len(body)
        try:
            writer.write(head + body)
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def stats_snapshot(self) -> dict:
        return {
            "listen": f"http://{self.listen_host}:{self.port}",
            "strategy": self.pool.strategy,
            "uptime_sec": round(time.time() - self.stats.started, 1),
            "total_requests": self.stats.requests,
            "total_connects": self.stats.connects,
            "total_errors": self.stats.errors,
            "active_connections": self.stats.active_connections,
            "upstreams": [self._snapshot_upstream(u)
                          for u in self.pool.upstreams],
        }

    def _snapshot_upstream(self, upstream: Upstream) -> dict:
        snapshot = upstream.snapshot()
        snapshot["rate_kbps"] = round(
            upstream_rate(upstream, time.monotonic(), self.load_window) / 1024, 1)
        return snapshot

    async def health_loop(self) -> None:
        while True:
            for upstream in self.pool.upstreams:
                ok, detail = await check_upstream(upstream, self.health_timeout)
                upstream.last_check = time.time()
                upstream.last_check_ok = ok
                if ok:
                    self.pool.mark_up(upstream)
                else:
                    self.pool.mark_down(upstream, detail or "не отвечает")
            await asyncio.sleep(self.health_interval)

    async def load_ticker(self) -> None:
        """Периодически замеряет занятость канала апстримов (байт/с)."""
        while True:
            await asyncio.sleep(self.load_interval)
            now = time.monotonic()
            cutoff = now - self.load_window
            for upstream in self.pool.upstreams:
                delta = upstream.bytes_total - upstream.last_sampled_bytes
                upstream.last_sampled_bytes = upstream.bytes_total
                upstream.rate_samples.append((now, delta))
                while (upstream.rate_samples
                       and upstream.rate_samples[0][0] < cutoff):
                    upstream.rate_samples.popleft()


async def check_upstream(upstream: Upstream,
                         timeout: float) -> tuple[bool, str | None]:
    """Проверка живости: TCP-соединение + любой HTTP-ответ на OPTIONS *."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(upstream.host, upstream.port,
                                    ssl=upstream.ssl_context),
            timeout)
    except Exception as exc:
        return False, f"нет соединения: {exc}"
    try:
        probe = (
            b"OPTIONS * HTTP/1.1\r\n"
            + f"Host: {upstream.host}:{upstream.port}\r\n".encode()
            + b"User-Agent: proxy-balance/1.0\r\n"
            b"Connection: close\r\n\r\n"
        )
        writer.write(probe)
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout)
        if line.startswith(b"HTTP/"):
            return True, None
        return False, f"неожиданный ответ: {line[:60]!r}"
    except asyncio.TimeoutError:
        return False, "таймаут"
    except (ConnectionError, OSError) as exc:
        return False, f"ошибка соединения: {exc}"
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


# ---------------------------------------------------------------------------
# Запуск
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Конфиг (TOML)
# ---------------------------------------------------------------------------

def default_config_path() -> str:
    """Путь к конфигу по умолчанию: balancer.toml рядом со скриптом."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        DEFAULT_CONFIG_NAME)


def load_config(path: str, *, required: bool = False) -> dict:
    """Читает TOML-конфиг и возвращает словарь параметров.

    Отсутствующий файл — не ошибка (работаем на значениях по умолчанию),
    если только путь не задан явно через --config (required=True).
    """
    if not os.path.isfile(path):
        if required:
            raise SystemExit(f"файл конфига не найден: {path}")
        return {}
    if tomllib is None:
        raise SystemExit(
            f"чтение TOML-конфига требует Python 3.11+ (модуль tomllib): {path}")
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise SystemExit(f"не удалось прочитать конфиг {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SystemExit(f"некорректный TOML в {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"ожидалась таблица верхнего уровня в {path}")
    unknown = sorted(set(data) - set(SETTINGS_DEFAULTS))
    if unknown:
        raise SystemExit(f"неизвестные параметры в {path}: {', '.join(unknown)}")
    _validate_config(path, data)
    return data


def _validate_config(path: str, data: dict) -> None:
    """Проверяет типы и допустимые значения параметров из конфига."""
    def bad(message: str) -> SystemExit:
        return SystemExit(f"некорректный конфиг {path}: {message}")

    if "upstreams" in data:
        ups = data["upstreams"]
        if (not isinstance(ups, list) or not ups
                or not all(isinstance(u, str) and u.strip() for u in ups)):
            raise bad("'upstreams' должен быть непустым списком строк")
        for spec in ups:
            try:
                parse_upstream(spec)
            except argparse.ArgumentTypeError as exc:
                raise bad(f"'upstreams': {exc}") from exc
    for name in ("port", "stats_port", "hash_overflow"):
        if name in data and type(data[name]) is not int:
            raise bad(f"{name!r} должен быть целым числом")
    for name in ("hash_bandwidth_overflow", "load_interval", "load_window",
                 "connect_timeout", "head_timeout", "idle_timeout",
                 "health_interval", "health_timeout"):
        if name in data and type(data[name]) not in (int, float):
            raise bad(f"{name!r} должен быть числом")
    if "strategy" in data and data["strategy"] not in STRATEGIES:
        raise bad(f"'strategy' должен быть одним из: {', '.join(STRATEGIES)}")
    if "log_level" in data and data["log_level"] not in LOG_LEVELS:
        raise bad(f"'log_level' должен быть одним из: {', '.join(LOG_LEVELS)}")


def resolve_settings(args: argparse.Namespace,
                     config: dict) -> argparse.Namespace:
    """Собирает итоговые настройки: CLI > конфиг > встроенные значения."""
    settings = argparse.Namespace()
    for name, default in SETTINGS_DEFAULTS.items():
        value = getattr(args, name, None)
        if value is None and name in config:
            value = config[name]
        if value is None:
            value = default
        setattr(settings, name, value)
    return settings


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Разбирает ключи командной строки.

    Значения по умолчанию здесь намеренно None (не задано): реальные
    значения подмешиваются из конфига и SETTINGS_DEFAULTS в resolve_settings().
    """
    parser = argparse.ArgumentParser(
        description="Балансировщик нагрузки между HTTP-прокси. "
                    "Приоритет настроек: ключи командной строки > TOML-конфиг "
                    f"(--config, по умолчанию {DEFAULT_CONFIG_NAME} рядом со "
                    "скриптом) > встроенные значения по умолчанию.")
    parser.add_argument("--config", default=None, metavar="PATH",
                        help="путь к TOML-конфигу")
    parser.add_argument("--listen", default=None,
                        help="адрес для приёма запросов (по умолчанию: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None,
                        help="порт балансировщика (по умолчанию: 3131)")
    parser.add_argument("--stats-port", type=int, default=None,
                        help="порт статистики (по умолчанию: 3132; 0 — отключить)")
    parser.add_argument("--upstreams", nargs="+", default=None, metavar="URL",
                        help="адреса апстримов, например http://proxy1.example:3130 "
                             "(по умолчанию: из balancer.toml)")
    parser.add_argument("--strategy", default=None, choices=STRATEGIES,
                        help="алгоритм выбора апстрима (по умолчанию: ip-hash-lc): "
                             "round-robin — по кругу; least-connections — по минимуму "
                             "активных запросов; ip-hash — по хешу IP клиента "
                             "(sticky sessions); ip-hash-lc — sticky по IP, но пока "
                             "закреплённый апстрим перегружен (запросы или канал), "
                             "новые запросы уходят на наименее загруженный")
    parser.add_argument("--hash-overflow", type=int, default=None,
                        help="для ip-hash-lc: отклоняться от закреплённого "
                             "апстрима, когда его активных запросов больше "
                             "минимума по пулу на эту величину (по умолчанию: 1; "
                             "0 — перелив при любом перевесе по числу запросов)")
    parser.add_argument("--hash-bandwidth-overflow", type=float, default=None,
                        help="для ip-hash-lc: перелив, когда канал "
                             "закреплённого апстрима занят сильнее минимального "
                             "по пулу на этот порог, КБ/с (скользящее окно "
                             "--load-window; по умолчанию: 64; 0 — реагировать "
                             "на любой перекос трафика)")
    parser.add_argument("--load-interval", type=float, default=None,
                        help="период замера трафика апстримов, с (по умолчанию: 1)")
    parser.add_argument("--load-window", type=float, default=None,
                        help="скользящее окно замера трафика, с (по умолчанию: 5)")
    parser.add_argument("--connect-timeout", type=float, default=None,
                        help="таймаут подключения к апстриму, с (по умолчанию: 10)")
    parser.add_argument("--head-timeout", type=float, default=None,
                        help="таймаут ожидания заголовков ответа, с (по умолчанию: 60)")
    parser.add_argument("--idle-timeout", type=float, default=None,
                        help="таймаут простоя соединения, с (по умолчанию: 120)")
    parser.add_argument("--health-interval", type=float, default=None,
                        help="интервал проверки апстримов, с (по умолчанию: 5)")
    parser.add_argument("--health-timeout", type=float, default=None,
                        help="таймаут проверки апстрима, с (по умолчанию: 5)")
    parser.add_argument("--log-level", default=None, choices=LOG_LEVELS,
                        help="уровень логирования (по умолчанию: INFO)")
    return parser.parse_args(argv)


async def async_main(args: argparse.Namespace) -> None:
    balancer = Balancer(args)
    proxy_server = await asyncio.start_server(
        balancer.handle_client, args.listen, args.port)
    LOG.info("балансировщик слушает на %s:%d", args.listen, args.port)
    LOG.info("апстримы: %s", ", ".join(u.url for u in balancer.pool.upstreams))
    LOG.info("стратегия балансировки: %s", balancer.pool.strategy)

    if args.stats_port:
        stats_server = await asyncio.start_server(
            balancer.handle_stats, args.listen, args.stats_port)
        LOG.info("статистика: http://%s:%d/", args.listen, args.stats_port)
    else:
        stats_server = None

    health_task = asyncio.create_task(balancer.health_loop())
    load_task = asyncio.create_task(balancer.load_ticker())

    stop = asyncio.Event()

    def request_stop() -> None:
        LOG.info("получен сигнал остановки, завершаюсь...")
        stop.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, request_stop)
        except NotImplementedError:
            pass  # Windows: сработает KeyboardInterrupt

    try:
        await stop.wait()
    except KeyboardInterrupt:
        pass
    finally:
        health_task.cancel()
        load_task.cancel()
        proxy_server.close()
        if stats_server is not None:
            stats_server.close()
        await asyncio.gather(health_task, load_task, return_exceptions=True)
        await proxy_server.wait_closed()
        if stats_server is not None:
            await stats_server.wait_closed()
        LOG.info("остановлен. Всего запросов: %d, CONNECT: %d, ошибок: %d",
                 balancer.stats.requests, balancer.stats.connects,
                 balancer.stats.errors)


def main() -> None:
    for stream in (sys.stdout, sys.stderr):  # UTF-8 даже при перенаправлении вывода
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = parse_args()
    config_path = args.config or default_config_path()
    config = load_config(config_path, required=args.config is not None)
    log_level = (args.log_level or config.get("log_level")
                 or SETTINGS_DEFAULTS["log_level"])
    logging.basicConfig(
        level=getattr(logging, log_level),
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S")
    if config:
        LOG.info("конфиг %s: %s", config_path, ", ".join(sorted(config)))
    settings = resolve_settings(args, config)
    try:
        asyncio.run(async_main(settings))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()