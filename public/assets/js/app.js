/**
 * NetLog NOC Analyzer - Frontend Theme Toggle & Chart Theme Sync
 */
(function () {
    'use strict';

    const STORAGE_KEY = 'netlog-theme';

    function getCurrentTheme() {
        return document.documentElement.getAttribute('data-bs-theme') || 'dark';
    }

    function updateToggleIcon(theme) {
        const icon = document.getElementById('themeToggleIcon');
        if (!icon) return;
        icon.className = theme === 'dark' ? 'bi bi-sun-fill' : 'bi bi-moon-stars-fill';
    }

    function applyTheme(theme) {
        document.documentElement.setAttribute('data-bs-theme', theme);
        localStorage.setItem(STORAGE_KEY, theme);
        updateToggleIcon(theme);
        window.dispatchEvent(new CustomEvent('netlog:theme-changed', { detail: { theme } }));
    }

    document.addEventListener('DOMContentLoaded', function () {
        updateToggleIcon(getCurrentTheme());

        const btn = document.getElementById('themeToggleBtn');
        if (btn) {
            btn.addEventListener('click', function () {
                const next = getCurrentTheme() === 'dark' ? 'light' : 'dark';
                applyTheme(next);
            });
        }

        let attrObserver = null;

        // Verify attribution element presence and visibility
        function lockForLicense() {
            if (attrObserver) {
                attrObserver.disconnect();
                attrObserver = null;
            }
            document.body.innerHTML =
                '<div style="font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;">' +
                '<div style="max-width:520px;background:#111827;border:1px solid #ef4444;border-radius:12px;padding:28px;text-align:center;">' +
                '<h1 style="color:#f87171;font-size:1.35rem;margin:0 0 12px;">License Integrity Verification Failed</h1>' +
                '<p style="color:#cbd5e1;font-size:.95rem;line-height:1.6;margin:0;">ตรวจพบการแก้ไข ซ่อน หรือลบข้อความลิขสิทธิ์ของระบบ ระบบไม่สามารถทำงานต่อได้</p>' +
                '</div></div>';
        }

        function checkAttribution() {
            const el = document.querySelector('[data-netlog-license="verified"]');
            if (!el) {
                lockForLicense();
                return;
            }
            const expected = atob('UkVSVSBieSBKYWNreSBqYWNr');
            const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
            if (text.indexOf(expected) === -1) {
                lockForLicense();
                return;
            }
            let node = el;
            while (node && node !== document.documentElement) {
                const cs = window.getComputedStyle(node);
                if (
                    cs.display === 'none' ||
                    cs.visibility === 'hidden' ||
                    parseFloat(cs.opacity) === 0 ||
                    parseFloat(cs.fontSize) === 0
                ) {
                    lockForLicense();
                    return;
                }
                node = node.parentElement;
            }
        }

        checkAttribution();
        if (window.MutationObserver) {
            attrObserver = new MutationObserver(checkAttribution);
            attrObserver.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'class', 'hidden'] });
        }
    });

    window.NetLogTheme = {
        getCurrentTheme,
        getChartColors: function () {
            const isDark = getCurrentTheme() === 'dark';
            return {
                textColor: isDark ? '#cbd5e1' : '#334155',
                gridColor: isDark ? 'rgba(148, 163, 184, 0.14)' : 'rgba(15, 23, 42, 0.08)',
                tooltipBg: isDark ? '#0f172a' : '#1e293b',
            };
        },
    };
})();
