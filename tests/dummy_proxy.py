#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Фиктивный апстрим-прокси для тестов балансировщика.

Отвечает:
  * OPTIONS *         -> 200 (для health-проверок);
  * GET в proxy-form  -> 200, тело "via <порт> (proxy-form): <цель>";
  * GET в origin-form -> 200, тело "via <порт> (origin-form): <путь>";
  * POST              -> 200 (chunked), тело "echo:<полученное тело>";
  * CONNECT           -> 200 и эхо всего присланного;
  * GET /__sleep?ms=N -> подождать N миллисекунд и ответить как обычно;
  * GET /__big?bytes=N&chunk=M&sleep=S -> медленно стримить N байт
    («жирное» соединение, занявшее канал);
  * GET /__shutdown   -> 200 "bye" и выход из процесса.
"""
import asyncio
import os
import sys
from urllib.parse import parse_qs, urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18081


async def read_head(reader):
    lines = []
    while True:
        line = await reader.readline()
        if not line or line in (b"\r\n", b"\n"):
            break
        lines.append(line)
    if not lines:
        return None, {}
    parts = lines[0].split()
    headers = {}
    for h in lines[1:]:
        k, _, v = h.partition(b":")
        headers[k.decode().strip().lower()] = v.decode().strip()
    method = parts[0].decode() if parts else ""
    target = parts[1].decode() if len(parts) > 1 else ""
    return (method, target), headers


async def read_body(reader, headers):
    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        payload = b""
        while True:
            size_line = await reader.readline()
            size = int(size_line.split(b";")[0].strip(), 16)
            if size == 0:
                while True:  # хвостовые заголовки
                    t = await reader.readline()
                    if not t or t in (b"\r\n", b"\n"):
                        break
                return payload
            payload += await reader.readexactly(size)
            await reader.readexactly(2)
    content_length = headers.get("content-length")
    if content_length:
        n = int(content_length)
        return await reader.readexactly(n) if n else b""
    return b""


def chunked(data: bytes) -> bytes:
    return b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data)


async def handle(reader, writer):
    try:
        parsed, headers = await read_head(reader)
        if parsed is None:
            return
        method, target = parsed
        if method == "OPTIONS":
            resp = (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n")
        elif method == "CONNECT":
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            while True:  # режим туннеля: эхо
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
            return
        elif target == "/__shutdown":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
                         b"Connection: close\r\n\r\nbye")
            await writer.drain()
            writer.close()
            os._exit(0)
        elif "__big" in target:
            # «жирное» соединение: медленно стримим большой ответ,
            # чтобы канал апстрима был заметно занят
            query = parse_qs(urlsplit(target).query)
            total = int(query.get("bytes", ["100000"])[0])
            chunk_size = int(query.get("chunk", ["16384"])[0])
            chunk_sleep = float(query.get("sleep", ["0.01"])[0])
            writer.write(b"HTTP/1.1 200 OK\r\n"
                         b"Content-Type: application/octet-stream\r\n"
                         b"X-Via-Port: %d\r\n"
                         b"Content-Length: %d\r\n"
                         b"Connection: close\r\n\r\n" % (PORT, total))
            await writer.drain()
            sent = 0
            while sent < total:
                step = min(chunk_size, total - sent)
                writer.write(b"x" * step)
                await writer.drain()
                sent += step
                await asyncio.sleep(chunk_sleep)
            return
        else:
            if "__sleep" in target:  # искусственная задержка для тестов
                query = parse_qs(urlsplit(target).query)
                delay_ms = int(query.get("ms", ["100"])[0])
                await asyncio.sleep(delay_ms / 1000)
            payload = await read_body(reader, headers)
            if method == "POST":
                body = chunked(b"echo:" + payload)
                extra = b"Transfer-Encoding: chunked\r\n"
            elif target.startswith(("http://", "https://")):
                body = f"via {PORT} (proxy-form): {target}".encode()
                extra = b"Content-Length: %d\r\n" % len(body)
            else:
                body = f"via {PORT} (origin-form): {target}".encode()
                extra = b"Content-Length: %d\r\n" % len(body)
            resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    + extra + b"Connection: close\r\n\r\n" + body)
        writer.write(resp)
        await writer.drain()
    except (ConnectionError, OSError, asyncio.IncompleteReadError, ValueError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())