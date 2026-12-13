# Security Panel Lite — Dockerfile
# 本專案只用 Python 標準庫，不需要 pip 安裝任何套件
FROM python:3.12-slim

WORKDIR /app

# 程式與範本、靜態檔（.dockerignore 會排除 data／config 等執行期資料）
COPY . .

ENV PORT=8088 \
    FETCH_INTERVAL=3600 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

# 執行期資料目錄（掛載 volume 後可持久保存）
RUN mkdir -p data/history data/weekly data/monthly data/partial data/status_history config backups

EXPOSE 8088

# 讀取頁面免登入，健康檢查走 /health
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8088/health', timeout=5).status == 200 else 1)"

CMD ["python", "server.py"]
