# Балансировщик нагрузки между HTTP-прокси.
# Сборка:  docker build -t proxy-balance .
# Запуск:  docker run --rm -p 3131:3131 -p 3132:3132 proxy-balance
# (или через docker-compose.yml: docker compose up -d --build)
FROM python:3.12-slim

WORKDIR /app

COPY balancer.py balancer.toml ./

# Работаем под непривилегированным пользователем
RUN useradd --create-home --uid 10001 balancer \
    && chown -R balancer:balancer /app
USER balancer

EXPOSE 3131 3132

# Живость: порт балансировщика принимает TCP-соединения.
# Если меняете port в balancer.toml — поправьте и эту строку.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 3131), 2).close()"]

CMD ["python", "balancer.py"]
