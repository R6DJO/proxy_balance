#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дымовые тесты балансировщика.

Поднимает два фиктивных апстрима и три экземпляра балансировщика (по одному
на стратегию) на свободных портах и проверяет:

Стратегия round-robin:
  A. запросы чередуются между апстримами (proxy-form, absolute-form цель);
  B. обычные (origin-form) запросы тоже чередуются;
  C. keep-alive: два запроса в одном соединении -> разные апстримы;
  D. CONNECT-туннель через апстрим-прокси;
  E. статистика на служебном порту;
  F. отказ апстрима: ретрай на живой + возврат в ротацию после перезапуска;
  G. POST с Content-Length доходит целиком;
  H. POST с chunked-телом доходит целиком (и в обе стороны).

Стратегия least-connections:
  LC. пока один апстрим занят долгим запросом, новый запрос уходит
      на незанятый; счётчики активных запросов обнуляются.

Стратегия ip-hash:
  IH. все запросы одного клиента идут на один апстрим; при отказе этого
      апстрима трафик уходит на второй; после восстановления привязка
      возвращается на тот же апстрим.

Стратегия ip-hash-lc:
  LCH. в простое клиент закреплён за тем же апстримом, что и у ip-hash;
       когда закреплённый апстрим перегружен (очередь запросов или
       «жирное» соединение, занявшее канал), новые запросы уходят на
       другой апстрим; после выравнивания нагрузки — возвращаются
       к закреплённому.

Финал:
  FB. когда все апстримы легли -> 502.

Кольцо ip-hash (проверки в-process, без сети):
  R. разные IP распределяются между апстримами примерно равномерно,
     один и тот же IP стабильно закреплён за одним апстримом —
     в том числе после «перезапуска» (нового пула).

Запуск:  python tests/smoke.py
"""
import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import balancer  # noqa: E402  — процессные проверки кольца хеширования

PY = sys.executable
BALANCER = ROOT / "balancer.py"
DUMMY = Path(__file__).resolve().parent / "dummy_proxy.py"

HEALTH_INTERVAL = 1.5

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"[{'OK ' if cond else 'FAIL'}] {name}" + (f" — {detail}" if not cond and detail else ""))
    if not cond:
        failures.append(name)


# ---------------------------------------------------------------------------
# Сетевые помощники
# ---------------------------------------------------------------------------

class Conn:
    """Буферизованный читатель поверх сокета."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def _fill(self) -> None:
        data = self.sock.recv(65536)
        if not data:
            raise EOFError
        self.buf += data

    def readline(self) -> bytes:
        while b"\r\n" not in self.buf:
            self._fill()
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line + b"\r\n"

    def readn(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def readall(self) -> bytes:
        while True:
            try:
                self._fill()
            except EOFError:
                break
        out, self.buf = self.buf, b""
        return out


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def read_response(conn: Conn, timeout: float = 5.0):
    """Читает один HTTP-ответ. Возвращает (status, body, headers)."""
    conn.sock.settimeout(timeout)
    try:
        status_line = conn.readline()
    except EOFError:
        return 0, b"", {}
    parts = status_line.split()
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return 0, b"", {}
    headers = {}
    while True:
        line = conn.readline()
        if line in (b"\r\n", b"\n"):
            break
        k, _, v = line.partition(b":")
        headers[k.decode().strip().lower()] = v.decode().strip()
    if status in (204, 304):
        body = b""
    elif "chunked" in headers.get("transfer-encoding", ""):
        body = b""
        while True:
            size_line = conn.readline()
            size = int(size_line.split(b";")[0], 16)
            if size == 0:
                while True:
                    t = conn.readline()
                    if t in (b"\r\n", b"\n"):
                        break
                break
            body += conn.readn(size)
            conn.readn(2)  # CRLF после данных чанка
    elif "content-length" in headers:
        body = conn.readn(int(headers["content-length"]))
    else:
        body = conn.readall()
    return status, body, headers


def http_transaction(payload: bytes, port: int, timeout: float = 5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(payload)
        return read_response(Conn(s), timeout)
    finally:
        s.close()


def get_proxy_form(path: str, close: bool = True) -> bytes:
    conn_header = "Connection: close\r\n" if close else ""
    return (f"GET http://example.com/{path} HTTP/1.1\r\n"
            f"Host: example.com\r\n{conn_header}\r\n").encode()


def get_origin_form(path: str, close: bool = True) -> bytes:
    conn_header = "Connection: close\r\n" if close else ""
    return (f"GET /{path} HTTP/1.1\r\nHost: lb.local\r\n{conn_header}\r\n").encode()


def shutdown(port: int) -> None:
    http_transaction(b"GET /__shutdown HTTP/1.1\r\nHost: x\r\n"
                     b"Connection: close\r\n\r\n", port)


def spawn_dummy(port: int) -> subprocess.Popen:
    return subprocess.Popen([PY, str(DUMMY), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def spawn_balancer(port: int, stats_port: int, upstreams: list[str],
                   log_file, strategy: str = "round-robin",
                   extra_args: list[str] | None = None) -> subprocess.Popen:
    return subprocess.Popen(
        [PY, str(BALANCER),
         "--listen", "127.0.0.1",
         "--port", str(port),
         "--stats-port", str(stats_port),
         "--upstreams", *upstreams,
         "--strategy", strategy,
         "--health-interval", str(HEALTH_INTERVAL),
         "--health-timeout", "1",
         "--log-level", "WARNING",
         *(extra_args or [])],
        stdout=log_file, stderr=log_file,
        env={**os.environ, "PYTHONUNBUFFERED": "1"})


# ---------------------------------------------------------------------------
# Основной сценарий
# ---------------------------------------------------------------------------

def test_ip_hash_ring() -> None:
    """Процессные проверки ip-hash: распределение, привязка, стабильность."""
    upstreams = [balancer.parse_upstream("http://10.0.0.1:3130"),
                 balancer.parse_upstream("http://10.0.0.2:3130")]
    pool = balancer.Pool(upstreams, strategy="ip-hash")
    pool2 = balancer.Pool([balancer.parse_upstream(u.url) for u in upstreams],
                          strategy="ip-hash")

    # 1. Разные клиенты распределяются между апстримами примерно поровну
    counts: dict[str, int] = {}
    for i in range(1000):
        ip = f"192.168.{i // 256}.{i % 256}"
        chosen = pool.pick_sequence(ip)[0].url
        counts[chosen] = counts.get(chosen, 0) + 1
    check("R: 1000 разных IP распределяются между апстримами равномерно",
          len(counts) == 2 and all(400 <= count <= 600
                                   for count in counts.values()),
          str(counts))

    # 2. Один клиент всегда закреплён за своим апстримом
    ip = "203.0.113.7"
    pinned = {pool.pick_sequence(ip)[0].url for _ in range(5)}
    check("R: один IP всегда закреплён за одним апстримом",
          len(pinned) == 1, str(pinned))

    # 3. Привязка переживает «перезапуск» (новый пул с теми же апстримами)
    sample = [f"198.51.100.{i}" for i in range(50)]
    same = all(pool.pick_sequence(ip)[0].url == pool2.pick_sequence(ip)[0].url
               for ip in sample)
    check("R: после перезапуска привязка сохраняется (кольцо стабильно)", same)

    # 4. Стратегия по умолчанию (пустой конфиг — встроенное значение)
    default_settings = balancer.resolve_settings(balancer.parse_args([]), {})
    check("R: стратегия по умолчанию — ip-hash-lc",
          default_settings.strategy == "ip-hash-lc",
          default_settings.strategy)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # UTF-8 даже при перенаправлении вывода
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")

    test_ip_hash_ring()

    pa, pb = free_port(), free_port()
    rr_port, rr_stats_port = free_port(), free_port()
    lc_port, lc_stats_port = free_port(), free_port()
    ih_port = free_port()
    ihlc_port, ihlc_stats_port = free_port(), free_port()
    log_path = Path(tempfile.gettempdir()) / "proxy_balance_smoke.log"

    procs: list[subprocess.Popen] = []
    dummies: dict[str, subprocess.Popen] = {}
    log_file = open(log_path, "wb")
    try:
        def spawn_upstream(label: str, port: int) -> None:
            dummies[label] = spawn_dummy(port)
            procs.append(dummies[label])
            assert wait_port(port), f"фиктивный апстрим {label} не поднялся"

        spawn_upstream("A", pa)
        spawn_upstream("B", pb)
        upstreams = [f"http://127.0.0.1:{pa}", f"http://127.0.0.1:{pb}"]

        def which(body: bytes) -> str:
            text = body.decode(errors="replace")
            if f"via {pa}" in text:
                return "A"
            if f"via {pb}" in text:
                return "B"
            return "?"

        def which_via(headers: dict) -> str:
            """Определяет апстрим по заголовку X-Via-Port (для __big)."""
            port_text = headers.get("x-via-port", "")
            if port_text == str(pa):
                return "A"
            if port_text == str(pb):
                return "B"
            return "?"

        # ==================== Стратегия: round-robin ====================
        rr = spawn_balancer(rr_port, rr_stats_port, upstreams, log_file)
        procs.append(rr)
        assert wait_port(rr_port), "балансировщик round-robin не поднялся"

        # A. round-robin, proxy-form
        seen = []
        ok = True
        for i in range(6):
            status, body, _ = http_transaction(get_proxy_form(f"p{i}"), rr_port)
            ok &= status == 200
            seen.append(which(body))
        check("A: proxy-form запросы чередуются между апстримами",
              ok and seen.count("A") == 3 and seen.count("B") == 3, str(seen))
        status, body, _ = http_transaction(get_proxy_form("target-check"), rr_port)
        check("A: absolute-form цель сохранена",
              b"proxy-form): http://example.com/target-check" in body, body[:120])

        # B. round-robin, origin-form
        seen = []
        ok = True
        for i in range(4):
            status, body, _ = http_transaction(get_origin_form(f"hello{i}"), rr_port)
            ok &= status == 200
            seen.append(which(body))
        check("B: origin-form запросы чередуются между апстримами",
              ok and "A" in seen and "B" in seen, str(seen))

        # C. keep-alive: два запроса в одном соединении
        s = socket.create_connection(("127.0.0.1", rr_port), timeout=5)
        conn = Conn(s)
        s.sendall(get_origin_form("ka1", close=False))
        st1, body1, _ = read_response(conn)
        s.sendall(get_origin_form("ka2", close=False))
        st2, body2, _ = read_response(conn)
        s.close()
        check("C: два запроса в одном соединении уходят на разные апстримы",
              st1 == 200 and st2 == 200 and which(body1) != which(body2),
              f"{st1}/{which(body1)} {st2}/{which(body2)}")

        # D. CONNECT-туннель
        s = socket.create_connection(("127.0.0.1", rr_port), timeout=5)
        s.sendall(b"CONNECT echo.example.com:443 HTTP/1.1\r\n"
                  b"Host: echo.example.com:443\r\n\r\n")
        conn = Conn(s)
        status_line = conn.readline()
        check("D: CONNECT получает 200 от апстрима", b" 200 " in status_line,
              repr(status_line))
        while True:  # остаток заголовков
            if conn.readline() in (b"\r\n", b"\n"):
                break
        s.sendall(b"ping-123")
        echo = conn.readn(8)
        check("D: туннель пропускает данные", echo == b"ping-123", repr(echo))
        s.close()

        # E. статистика
        with urllib.request.urlopen(f"http://127.0.0.1:{rr_stats_port}", timeout=5) as r:
            stats = json.load(r)
        check("E: статистика отдаётся и считает запросы",
              stats["strategy"] == "round-robin"
              and stats["total_requests"] >= 11 and len(stats["upstreams"]) == 2
              and stats["total_connects"] >= 1,
              json.dumps(stats, ensure_ascii=False)[:300])

        # F. отказ апстрима
        with contextlib.suppress(Exception):
            shutdown(pa)
        deadline = time.time() + 3
        while dummies["A"].poll() is None and time.time() < deadline:
            time.sleep(0.1)
        check("F: апстрим A остановлен", dummies["A"].poll() is not None)

        oks = []
        for i in range(3):
            status, body, _ = http_transaction(get_proxy_form(f"failover{i}"), rr_port)
            oks.append(status == 200 and which(body) == "B")
        check("F: мёртвый апстрим пропускается, запросы идут через живой",
              all(oks), str(oks))

        spawn_upstream("A", pa)  # поднимаем A заново на том же порту
        time.sleep(HEALTH_INTERVAL * 2 + 1)  # ждём возврата в ротацию
        seen = set()
        for i in range(4):
            status, body, _ = http_transaction(get_proxy_form(f"back{i}"), rr_port)
            seen.add(which(body))
        check("F: восстановленный апстрим снова в ротации", seen == {"A", "B"}, str(seen))

        # G. POST с Content-Length
        payload_body = b"hello-body-12345"
        payload = (f"POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\n"
                   f"Content-Length: {len(payload_body)}\r\nConnection: close\r\n\r\n"
                   ).encode() + payload_body
        status, body, _ = http_transaction(payload, rr_port)
        check("G: POST с Content-Length дошёл целиком",
              status == 200 and body == b"echo:" + payload_body, repr(body[:120]))

        # H. POST с chunked
        chunk_data = b"chunked-data-abcdef"
        chunked_body = b"%x\r\n%s\r\n0\r\n\r\n" % (len(chunk_data), chunk_data)
        payload = (b"POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\n"
                   b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n") + chunked_body
        status, body, _ = http_transaction(payload, rr_port)
        check("H: POST с chunked дошёл целиком (и ответ chunked разобран)",
              status == 200 and body == b"echo:" + chunk_data, repr(body[:120]))

        # ==================== Стратегия: least-connections ====================
        lc = spawn_balancer(lc_port, lc_stats_port, upstreams, log_file,
                            strategy="least-connections")
        procs.append(lc)
        assert wait_port(lc_port), "балансировщик least-connections не поднялся"

        # Долгий запрос держит один апстрим занятым...
        s1 = socket.create_connection(("127.0.0.1", lc_port), timeout=10)
        s1.sendall(get_proxy_form("__sleep?ms=1500"))
        time.sleep(0.3)
        # ...а новый запрос должен уйти на незанятый
        status_q, body_q, _ = http_transaction(get_origin_form("quick"), lc_port)
        status_s, body_s, _ = read_response(Conn(s1), timeout=10)
        s1.close()
        up_slow, up_quick = which(body_s), which(body_q)
        check("LC: пока апстрим занят, новый запрос уходит на незанятый",
              status_s == 200 and status_q == 200
              and {up_slow, up_quick} == {"A", "B"},
              f"долгий={up_slow}, быстрый={up_quick}")

        with urllib.request.urlopen(f"http://127.0.0.1:{lc_stats_port}", timeout=5) as r:
            lc_stats = json.load(r)
        check("LC: счётчики активных запросов обнулились",
              lc_stats.get("strategy") == "least-connections"
              and all(u["active"] == 0 for u in lc_stats["upstreams"]),
              json.dumps(lc_stats, ensure_ascii=False)[:300])

        # ==================== Стратегия: ip-hash ====================
        ih = spawn_balancer(ih_port, 0, upstreams, log_file, strategy="ip-hash")
        procs.append(ih)
        assert wait_port(ih_port), "балансировщик ip-hash не поднялся"

        seen = set()
        ok = True
        for i in range(6):
            status, body, _ = http_transaction(get_proxy_form(f"sticky{i}"), ih_port)
            ok &= status == 200
            seen.add(which(body))
        check("IH: все запросы одного клиента идут на один апстрим",
              ok and len(seen) == 1 and "?" not in seen, str(seen))
        sticky = seen.pop() if len(seen) == 1 else "A"
        sticky_port = pa if sticky == "A" else pb
        other = "B" if sticky == "A" else "A"

        # Закреплённый апстрим лёг: кольцо отправляет трафик на второй
        with contextlib.suppress(Exception):
            shutdown(sticky_port)
        deadline = time.time() + 3
        while dummies[sticky].poll() is None and time.time() < deadline:
            time.sleep(0.1)
        check(f"IH: закреплённый апстрим {sticky} остановлен",
              dummies[sticky].poll() is not None)

        seen = set()
        for i in range(3):
            status, body, _ = http_transaction(get_proxy_form(f"ih-fail{i}"), ih_port)
            seen.add(which(body) if status == 200 else "?")
        check("IH: при отказе закреплённого апстрима запросы уходят на второй",
              seen == {other}, str(seen))

        # Восстанавливаем его: привязка должна вернуться (кольцо стабильно)
        spawn_upstream(sticky, sticky_port)
        time.sleep(HEALTH_INTERVAL * 2 + 1)  # ждём, пока health-проверка вернёт его
        seen = set()
        for i in range(4):
            status, body, _ = http_transaction(get_proxy_form(f"ih-back{i}"), ih_port)
            seen.add(which(body))
        check("IH: после восстановления привязка снова на тот же апстрим",
              seen == {sticky}, str(seen))

        # ==================== Стратегия: ip-hash-lc ====================
        ihlc = spawn_balancer(ihlc_port, ihlc_stats_port, upstreams, log_file,
                              strategy="ip-hash-lc",
                              extra_args=["--load-window", "2",
                                          "--load-interval", "0.5"])
        procs.append(ihlc)
        assert wait_port(ihlc_port), "балансировщик ip-hash-lc не поднялся"

        # В простое клиент закреплён за тем же апстримом, что и у ip-hash
        seen = set()
        ok = True
        for i in range(6):
            status, body, _ = http_transaction(get_proxy_form(f"lch{i}"), ihlc_port)
            ok &= status == 200
            seen.add(which(body))
        check("LCH: в простое все запросы идут на закреплённый апстрим "
              "(тот же, что у ip-hash)",
              ok and seen == {sticky}, str(seen))

        # Пока закреплённый апстрим занят долгим запросом, новый уходит
        # на наименее загруженный
        home = sticky
        other = "B" if sticky == "A" else "A"
        s1 = socket.create_connection(("127.0.0.1", ihlc_port), timeout=10)
        s1.sendall(get_proxy_form("__sleep?ms=1200"))
        time.sleep(0.3)
        status_q, body_q, _ = http_transaction(get_origin_form("lch-overflow"),
                                               ihlc_port)
        status_s, body_s, _ = read_response(Conn(s1), timeout=10)
        s1.close()
        check("LCH: при перегрузе закреплённого апстрима новый запрос "
              "уходит на наименее загруженный",
              status_s == 200 and status_q == 200
              and which(body_s) == home and which(body_q) == other,
              f"закреплённый={which(body_s)}, новый={which(body_q)}")

        # Нагрузка выровнялась — клиент возвращается к закреплённому
        status, body, _ = http_transaction(get_proxy_form("lch-back"), ihlc_port)
        check("LCH: после разгрузки запрос снова идёт на закреплённый апстрим",
              status == 200 and which(body) == home, which(body))

        # «Жирное» соединение занимает канал закреплённого апстрима:
        # пока оно грузится, новые запросы уходят на другой апстрим,
        # а после выравнивания нагрузки — возвращаются
        s_big = socket.create_connection(("127.0.0.1", ihlc_port), timeout=15)
        s_big.sendall(get_proxy_form("__big?bytes=500000&chunk=25000&sleep=0.04"))
        time.sleep(0.4)
        status_o, body_o, _ = http_transaction(get_origin_form("lch-fat"),
                                               ihlc_port)
        status_b, body_b, headers_b = read_response(Conn(s_big), timeout=15)
        s_big.close()
        check("LCH: пока жирное соединение занимает канал, новый запрос "
              "уходит на другой апстрим",
              status_b == 200 and status_o == 200
              and which_via(headers_b) == home and which(body_o) == other,
              f"жирное={which_via(headers_b)}, новый={which(body_o)}")

        # Канал освободился и нагрузка выровнялась — снова закреплённый
        time.sleep(3.5)
        status, body, _ = http_transaction(get_proxy_form("lch-balanced"),
                                           ihlc_port)
        check("LCH: после выравнивания нагрузки запрос снова идёт на "
              "закреплённый апстрим",
              status == 200 and which(body) == home, which(body))

        with urllib.request.urlopen(f"http://127.0.0.1:{ihlc_stats_port}",
                                    timeout=5) as r:
            ihlc_stats = json.load(r)
        check("LCH: стратегия видна в статистике, счётчики обнулены",
              ihlc_stats.get("strategy") == "ip-hash-lc"
              and all(u["active"] == 0 for u in ihlc_stats["upstreams"]),
              json.dumps(ihlc_stats, ensure_ascii=False)[:300])

        # ==================== Все апстримы легли -> 502 ====================
        for port in (pa, pb):
            with contextlib.suppress(Exception):
                shutdown(port)
        time.sleep(0.5)
        status, _, _ = http_transaction(get_proxy_form("all-down"), rr_port)
        check("FB: все апстримы недоступны -> 502", status == 502,
              f"status={status}")

    except AssertionError as exc:
        check("инициализация тестов", False, str(exc))
    finally:
        for p in procs:
            with contextlib.suppress(Exception):
                p.kill()
                p.wait(timeout=5)
        log_file.close()

    print()
    if failures:
        print(f"ПРОВАЛЕНО: {len(failures)} — {', '.join(failures)}")
        print("\n--- хвост лога балансировщика ---")
        print(log_path.read_text(encoding="utf-8", errors="replace")[-3000:])
        return 1
    print("ВСЕ ТЕСТЫ ПРОЙДЕНЫ")
    return 0


if __name__ == "__main__":
    sys.exit(main())