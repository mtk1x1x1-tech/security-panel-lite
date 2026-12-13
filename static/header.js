/**
 * Security Panel Lite — 頁首輔助
 *
 * 窄螢幕時導覽列可橫向捲動；載入後把目前頁面（.nav-link.active）
 * 捲到導覽列中央，避免使用者一進頁面看不到自己在哪。
 * 純視覺輔助，沒有這個檔頁面仍可正常使用。
 */
(function () {
    'use strict';

    function centerActiveNav() {
        var nav = document.querySelector('.header-nav');
        if (!nav) return;
        if (nav.scrollWidth <= nav.clientWidth + 1) return;
        var active = nav.querySelector('.nav-link.active');
        if (!active) return;
        var target = active.offsetLeft - (nav.clientWidth - active.offsetWidth) / 2;
        var max = nav.scrollWidth - nav.clientWidth;
        nav.scrollLeft = Math.max(0, Math.min(target, max));
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', centerActiveNav, { once: true });
    } else {
        centerActiveNav();
    }
    window.addEventListener('resize', centerActiveNav, { passive: true });
})();
