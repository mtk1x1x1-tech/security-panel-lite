# Security Panel Lite - Dockerfile
# 多階段建構：建構階段 + 執行階段

# ── 建構階段 ───────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# 安裝建構依賴
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# 建立虛擬環境
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# 複製需求並安裝
COPY pyproject.toml .
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir .

# ── 執行階段 ────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

# 建立非 root 使用者
RUN groupadd -r appgroup && useradd -r -g appgroup -d /app -s /bin/bash appuser

WORKDIR /app

# 從 builder 複製虛擬環境
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# 複製應用程式碼
COPY --chown=appuser:appgroup . .

# 建立必要目錄
RUN mkdir -p data/history data/weekly data/monthly data/partial data/status_history backups config \
    && chown -R appuser:appgroup /app

# 切換到非 root 使用者
USER appuser

# 暴露端口
EXPOSE 8088

# 健康檢查
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8088/health || exit 1

# 啟動指令
CMD ["python", "server.py"]