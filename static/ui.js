/**
 * Security Panel Lite — 共用前端邏輯
 * API 封裝、通用工具函式、Toast 通知、日期格式化等
 */

// ── API 封裝 ─────────────────────────────────────────────────────
async function api(path, options = {}) {
    const defaults = {
        headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
        },
        credentials: 'same-origin',
    };
    const config = { ...defaults, ...options };
    if (config.body && typeof config.body === 'object') {
        config.body = JSON.stringify(config.body);
    }
    const resp = await fetch(path, config);
    if (!resp.ok) {
        let msg = `HTTP ${resp.status}`;
        try {
            const err = await resp.json();
            msg = err.error || msg;
        } catch {}
        throw new Error(msg);
    }
    const ct = resp.headers.get('Content-Type') || '';
    if (ct.includes('application/json')) {
        return resp.json();
    }
    return resp.text();
}

// 簡易 GET 封裝
async function getJson(path) {
    return api(path, { method: 'GET' });
}

// ── 日期/時間格式化 ──────────────────────────────────────────────
function formatTime(isoString) {
    if (!isoString) return '-';
    try {
        const d = new Date(isoString);
        if (isNaN(d.getTime())) return isoString;
        return d.toLocaleString('zh-TW', {
            year: 'numeric', month: '2-digit', day: '2-digit',
            hour: '2-digit', minute: '2-digit', second: '2-digit',
            hour12: false,
        });
    } catch {
        return isoString;
    }
}

function formatDate(isoString) {
    if (!isoString) return '-';
    try {
        const d = new Date(isoString);
        if (isNaN(d.getTime())) return isoString;
        return d.toLocaleDateString('zh-TW', {
            year: 'numeric', month: '2-digit', day: '2-digit',
        });
    } catch {
        return isoString;
    }
}

function formatRelativeTime(isoString) {
    if (!isoString) return '-';
    try {
        const d = new Date(isoString);
        if (isNaN(d.getTime())) return isoString;
        const diff = Date.now() - d.getTime();
        const seconds = Math.floor(diff / 1000);
        const minutes = Math.floor(seconds / 60);
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);
        if (seconds < 60) return '剛剛';
        if (minutes < 60) return `${minutes} 分鐘前`;
        if (hours < 24) return `${hours} 小時前`;
        if (days < 7) return `${days} 天前`;
        return formatDate(isoString);
    } catch {
        return isoString;
    }
}

// ── HTML Escape ──────────────────────────────────────────────────
function escapeHtml(text) {
    if (text == null) return '';
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

// ── Toast 通知系統 ───────────────────────────────────────────────
const Toast = {
    container: null,
    init() {
        if (this.container) return;
        this.container = document.createElement('div');
        this.container.className = 'toast-container';
        document.body.appendChild(this.container);
    },
    show(message, type = 'info', title = '', duration = 4000) {
        this.init();
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        const icons = {
            info: '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>',
            success: '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
            warning: '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
            error: '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
        };
        toast.innerHTML = `
            <div>${icons[type] || icons.info}</div>
            <div class="toast-content">
                ${title ? `<div class="toast-title">${escapeHtml(title)}</div>` : ''}
                <div class="toast-message">${escapeHtml(message)}</div>
            </div>
            <button class="toast-close" onclick="this.parentElement.remove()">&times;</button>
        `;
        this.container.appendChild(toast);
        if (duration > 0) {
            setTimeout(() => toast.remove(), duration);
        }
        return toast;
    },
    info(msg, title) { return this.show(msg, 'info', title); },
    success(msg, title) { return this.show(msg, 'success', title); },
    warning(msg, title) { return this.show(msg, 'warning', title); },
    error(msg, title) { return this.show(msg, 'error', title); },
};

// 簡易錯誤顯示（相容舊代碼）
function showError(msg) {
    Toast.error(msg, '錯誤');
}

// ── 複製到剪貼簿 ────────────────────────────────────────────────
async function copyToClipboard(text, successMsg = '已複製') {
    try {
        await navigator.clipboard.writeText(text);
        Toast.success(successMsg);
        return true;
    } catch (e) {
        Toast.error('複製失敗: ' + e.message);
        return false;
    }
}

// ── 防抖 ────────────────────────────────────────────────────────
function debounce(fn, delay = 300) {
    let timer;
    return (...args) => {
        clearTimeout(timer);
        timer = setTimeout(() => fn(...args), delay);
    };
}

// ── 節流 ────────────────────────────────────────────────────────
function throttle(fn, limit = 300) {
    let inThrottle;
    return (...args) => {
        if (!inThrottle) {
            fn(...args);
            inThrottle = true;
            setTimeout(() => inThrottle = false, limit);
        }
    };
}

// ── 表單序列化 ──────────────────────────────────────────────────
function serializeForm(form) {
    const data = {};
    new FormData(form).forEach((value, key) => {
        if (data[key]) {
            if (!Array.isArray(data[key])) data[key] = [data[key]];
            data[key].push(value);
        } else {
            data[key] = value;
        }
    });
    return data;
}

// ── 確認對話框 ──────────────────────────────────────────────────
function confirmAction(message, onConfirm, onCancel) {
    if (confirm(message)) {
        onConfirm?.();
    } else {
        onCancel?.();
    }
}

// ── 本地儲存包裝 ────────────────────────────────────────────────
const Storage = {
    get(key, defaultValue = null) {
        try {
            const val = localStorage.getItem(key);
            return val ? JSON.parse(val) : defaultValue;
        } catch {
            return defaultValue;
        }
    },
    set(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
            return true;
        } catch {
            return false;
        }
    },
    remove(key) {
        try {
            localStorage.removeItem(key);
            return true;
        } catch {
            return false;
        }
    },
};

// ── 安全 URL（僅允許 http(s):// 或站內相對路徑，阻擋 javascript:/data:） ──
function safeUrl(url) {
    const s = String(url == null ? '' : url).trim();
    if (!s) return '';
    const probe = s.replace(/[\x00-\x1f\x7f\s]/g, '').toLowerCase();
    if (probe.indexOf('http://') === 0 || probe.indexOf('https://') === 0) return s;
    if (s.charAt(0) === '/' && s.charAt(1) !== '/') return s;
    return '';
}

// ── 匯出到全域（供各頁面直接使用） ─────────────────────────────
window.api = api;
window.getJson = getJson;
window.formatTime = formatTime;
window.formatDate = formatDate;
window.formatRelativeTime = formatRelativeTime;
window.escapeHtml = escapeHtml;
window.Toast = Toast;
window.showError = showError;
window.copyToClipboard = copyToClipboard;
window.debounce = debounce;
window.throttle = throttle;
window.serializeForm = serializeForm;
window.confirmAction = confirmAction;
window.Storage = Storage;
window.safeUrl = safeUrl;

// 完整版相容的 UI 命名空間（週報／月報頁面使用 UI.safeUrl）
window.UI = window.UI || { safeUrl: safeUrl, escapeHtml: escapeHtml };

// ── 初始化：頁面離開時清理 ──────────────────────────────────────
window.addEventListener('beforeunload', () => {
    // 可選：儲存捲動位置等
});