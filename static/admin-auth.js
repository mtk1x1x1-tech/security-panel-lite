/**
 * Security Panel Lite — 管理權限前端（只有寫入操作會用到）
 *
 * 讀取頁面與查詢 API 不需要登入；送出寫入請求若伺服器回 401
 * （帶 X-Auth-Required），就跳出登入框，成功後自動重送一次原請求。
 * 第一次使用（X-Auth-Setup）會改成「設定管理密碼」。
 *
 * 用法：放在 <head> 或頁面 inline script 之前即可，不需修改各頁 fetch 寫法。
 */
(function () {
    'use strict';

    var rawFetch = window.fetch ? window.fetch.bind(window) : null;
    if (!rawFetch) return;

    var loginPromise = null;
    var styleInjected = false;

    function injectStyle() {
        if (styleInjected || document.getElementById('admin-auth-style')) return;
        styleInjected = true;
        var style = document.createElement('style');
        style.id = 'admin-auth-style';
        style.textContent = [
            '.admin-auth-overlay{position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.72);',
            'backdrop-filter:blur(2px);display:flex;align-items:center;justify-content:center;padding:16px;}',
            '.admin-auth-box{width:100%;max-width:380px;background:var(--bg-elevated,#232427);',
            'color:var(--text,#f7f8f8);border:1px solid var(--border-standard,rgba(255,255,255,.08));',
            'border-radius:12px;padding:22px 22px 18px;box-shadow:0 18px 50px rgba(0,0,0,.55);',
            'font-family:inherit;}',
            '.admin-auth-box h3{margin:0 0 8px;font-size:17px;color:var(--text,#f7f8f8);}',
            '.admin-auth-hint{margin:0 0 14px;font-size:12.5px;line-height:1.6;',
            'color:var(--text-secondary,#d0d6e0);}',
            '.admin-auth-input{width:100%;box-sizing:border-box;margin-bottom:10px;padding:10px 12px;',
            'border:1px solid var(--border-standard,rgba(255,255,255,.08));border-radius:8px;font-size:14px;',
            'background:var(--bg-input,#08090a);color:var(--text,#f7f8f8);}',
            '.admin-auth-input::placeholder{color:var(--text-muted,#8a8f98);}',
            '.admin-auth-input:focus{outline:2px solid var(--border-focus,#7170ff);outline-offset:0;}',
            '.admin-auth-error{min-height:18px;font-size:12.5px;color:var(--critical,#fb7185);',
            'margin-bottom:8px;}',
            '.admin-auth-actions{display:flex;justify-content:flex-end;gap:8px;}',
            '.admin-auth-btn{padding:8px 16px;border-radius:8px;font-size:13.5px;cursor:pointer;',
            'border:1px solid var(--border-standard,rgba(255,255,255,.08));',
            'background:var(--bg-hover,#191a1b);color:var(--text,#f7f8f8);}',
            '.admin-auth-btn:hover{background:var(--bg-elevated,#232427);}',
            '.admin-auth-btn.primary{background:var(--primary,#7170ff);border-color:var(--primary,#7170ff);',
            'color:#fff;}',
            '.admin-auth-btn.primary:hover{background:var(--primary-hover,#5f5ee6);}',
            '.admin-auth-btn:disabled{opacity:.6;cursor:default;}'
        ].join('');
        document.head.appendChild(style);
    }

    function openDialog(needsSetup) {
        return new Promise(function (resolve) {
            injectStyle();
            var overlay = document.createElement('div');
            overlay.className = 'admin-auth-overlay';
            overlay.innerHTML = [
                '<div class="admin-auth-box" role="dialog" aria-modal="true">',
                '<h3>' + (needsSetup ? '設定管理密碼' : '管理權限') + '</h3>',
                '<p class="admin-auth-hint">' + (needsSetup
                    ? '修改設定、刪除資料、關閉事件等寫入操作需要管理密碼。請先設定一組（至少 8 個字元），之後每次寫入前輸入。'
                    : '這個操作需要管理權限，請輸入管理密碼。') + '</p>',
                '<input type="password" class="admin-auth-input" id="adminAuthPwd" autocomplete="' +
                    (needsSetup ? 'new-password' : 'current-password') + '" placeholder="管理密碼">',
                needsSetup ? '<input type="password" class="admin-auth-input" id="adminAuthPwd2" autocomplete="new-password" placeholder="再輸入一次">' : '',
                '<div class="admin-auth-error" id="adminAuthError"></div>',
                '<div class="admin-auth-actions">',
                '<button type="button" class="admin-auth-btn" data-act="cancel">取消</button>',
                '<button type="button" class="admin-auth-btn primary" data-act="ok">' +
                    (needsSetup ? '設定並登入' : '登入') + '</button>',
                '</div></div>'
            ].join('');
            document.body.appendChild(overlay);

            var pwd = overlay.querySelector('#adminAuthPwd');
            var pwd2 = overlay.querySelector('#adminAuthPwd2');
            var errorEl = overlay.querySelector('#adminAuthError');
            var buttons = overlay.querySelectorAll('button');
            var finished = false;

            function close(ok) {
                if (finished) return;
                finished = true;
                overlay.remove();
                resolve(ok);
            }

            function setBusy(busy) {
                buttons.forEach(function (b) { b.disabled = busy; });
                pwd.disabled = busy;
                if (pwd2) pwd2.disabled = busy;
            }

            function submit() {
                errorEl.textContent = '';
                var value = pwd.value || '';
                if (value.length < 8) {
                    errorEl.textContent = '密碼至少 8 個字元';
                    return;
                }
                if (needsSetup && value !== (pwd2.value || '')) {
                    errorEl.textContent = '兩次輸入不一致';
                    return;
                }
                setBusy(true);
                rawFetch(needsSetup ? '/api/auth/setup' : '/api/auth/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ password: value })
                }).then(function (resp) {
                    return resp.json().catch(function () { return {}; });
                }).then(function (data) {
                    if (data && data.success) {
                        close(true);
                        return;
                    }
                    setBusy(false);
                    errorEl.textContent = (data && data.error) || '登入失敗';
                    pwd.select();
                }).catch(function (err) {
                    setBusy(false);
                    errorEl.textContent = '登入失敗：' + err.message;
                });
            }

            overlay.addEventListener('click', function (event) {
                var act = event.target && event.target.getAttribute && event.target.getAttribute('data-act');
                if (act === 'cancel') close(false);
                if (act === 'ok') submit();
            });
            overlay.addEventListener('keydown', function (event) {
                if (event.key === 'Escape') close(false);
                if (event.key === 'Enter') submit();
            });

            pwd.focus();
        });
    }

    function ensureLogin(needsSetup) {
        if (!loginPromise) {
            loginPromise = openDialog(needsSetup).then(function (ok) {
                loginPromise = null;
                return ok;
            }, function () {
                loginPromise = null;
                return false;
            });
        }
        return loginPromise;
    }

    window.fetch = function (input, init) {
        return rawFetch(input, init).then(function (resp) {
            if (resp.status !== 401 || !resp.headers.get('X-Auth-Required')) {
                return resp;
            }
            var needsSetup = resp.headers.get('X-Auth-Setup') === '1';
            return ensureLogin(needsSetup).then(function (ok) {
                if (!ok) return resp;
                return rawFetch(input, init);
            });
        });
    };

    // 供頁面手動使用（例如後台「登出」）
    window.AdminAuth = {
        login: function () { return ensureLogin(false); },
        check: function () {
            return rawFetch('/api/auth/check', { credentials: 'same-origin' })
                .then(function (r) { return r.json(); });
        },
        logout: function () {
            return rawFetch('/api/auth/logout', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' }
            }).then(function () { window.location.reload(); });
        }
    };
})();
