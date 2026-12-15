/* script.js — منطق الواجهة لمختبري AES و RSA
 * كل العمليات التشفيرية تتم في الخادم (aes.php و rsa.php)؛
 * هذا الملف يرسل الطلبات ويعرض النتائج فقط.
 * نستخدم textContent دائماً (وليس innerHTML) لحماية الصفحة من XSS.
 */
(function () {
    'use strict';

    var csrfMeta = document.querySelector('meta[name="csrf-token"]');
    var csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';

    function byId(id) { return document.getElementById(id); }

    /* ---------- الاتصال بالخادم ---------- */
    async function postJson(url, payload) {
        var response;
        try {
            response = await fetch(url, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken
                },
                body: JSON.stringify(payload)
            });
        } catch (networkError) {
            throw new Error('تعذّر الاتصال بالخادم. تأكد من تشغيل Apache وفتح الموقع عبر http://localhost/CipherZone_New/');
        }

        var data;
        try {
            data = await response.json();
        } catch (parseError) {
            throw new Error('استجابة غير صالحة من الخادم. تأكد أن ملفات PHP تعمل وأن الصفحة مفتوحة عبر localhost وليست ملفاً مباشراً.');
        }

        if (!response.ok || !data || data.ok !== true) {
            throw new Error(data && data.error ? data.error : 'حدث خطأ غير متوقع.');
        }
        return data;
    }

    /* ---------- عرض الرسائل والنتائج ---------- */
    function showStatus(statusId, type, message) {
        var box = byId(statusId);
        box.className = 'status status-' + type;
        box.textContent = message;
        box.hidden = false;
    }

    function hideElement(id) {
        var el = byId(id);
        if (el) { el.hidden = true; }
    }

    function renderMeta(metaId, rows) {
        var dl = byId(metaId);
        dl.textContent = '';
        if (!Array.isArray(rows) || rows.length === 0) { dl.hidden = true; return; }
        rows.forEach(function (row) {
            var dt = document.createElement('dt');
            var dd = document.createElement('dd');
            dt.textContent = row[0];
            dd.textContent = row[1];
            dl.appendChild(dt);
            dl.appendChild(dd);
        });
        dl.hidden = false;
    }

    function renderSteps(listId, boxId, steps) {
        var list = byId(listId);
        list.textContent = '';
        if (!Array.isArray(steps) || steps.length === 0) { byId(boxId).hidden = true; return; }
        steps.forEach(function (step) {
            var li = document.createElement('li');
            li.textContent = step;
            list.appendChild(li);
        });
        byId(boxId).hidden = false;
    }

    /* تعطيل الزر أثناء المعالجة لمنع الضغط المتكرر */
    async function withBusy(button, task) {
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
        try {
            await task();
        } finally {
            button.disabled = false;
            button.removeAttribute('aria-busy');
        }
    }

    /* ---------- النسخ إلى الحافظة ---------- */
    async function copyField(fieldId, statusId) {
        var field = byId(fieldId);
        var text = field.value;
        if (!text) {
            showStatus(statusId, 'error', 'لا يوجد محتوى للنسخ.');
            return;
        }
        try {
            await navigator.clipboard.writeText(text);
        } catch (clipboardError) {
            // بديل للمتصفحات/الاتصالات التي لا تسمح بواجهة الحافظة الحديثة
            field.focus();
            field.select();
            var copied = false;
            try { copied = document.execCommand('copy'); } catch (e) { copied = false; }
            if (!copied) {
                showStatus(statusId, 'error', 'تعذّر النسخ تلقائياً. حدد النص وانسخه يدوياً (Ctrl+C).');
                return;
            }
        }
        showStatus(statusId, 'success', 'تم النسخ إلى الحافظة.');
    }

    document.querySelectorAll('[data-copy]').forEach(function (button) {
        button.addEventListener('click', function () {
            copyField(button.getAttribute('data-copy'), button.getAttribute('data-status'));
        });
    });

    /* إظهار/إخفاء المفتاح السري */
    document.querySelectorAll('[data-toggle-password]').forEach(function (button) {
        button.addEventListener('click', function () {
            var input = byId(button.getAttribute('data-toggle-password'));
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.textContent = show ? 'إخفاء' : 'إظهار';
        });
    });

    /* قائمة الجوال */
    var navToggle = byId('nav-toggle');
    var mainNav = byId('main-nav');
    if (navToggle && mainNav) {
        navToggle.addEventListener('click', function () {
            var open = mainNav.classList.toggle('open');
            navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
        mainNav.querySelectorAll('a').forEach(function (link) {
            link.addEventListener('click', function () {
                mainNav.classList.remove('open');
                navToggle.setAttribute('aria-expanded', 'false');
            });
        });
    }

    /* ================= مختبر AES ================= */
    var aesEncrypt = byId('aes-encrypt');
    var aesDecrypt = byId('aes-decrypt');

    aesEncrypt.addEventListener('click', function () {
        withBusy(aesEncrypt, async function () {
            try {
                var data = await postJson('aes.php', {
                    action: 'encrypt',
                    text: byId('aes-text').value,
                    key: byId('aes-key').value
                });
                byId('aes-cipher').value = data.result;
                byId('aes-plain').value = '';
                renderMeta('aes-meta', data.meta);
                showStatus('aes-status', 'success', 'تم التشفير بنجاح. انسخ النص المشفر أو اضغط «فك التشفير» لتجربته.');
            } catch (error) {
                renderMeta('aes-meta', null);
                showStatus('aes-status', 'error', error.message);
            }
        });
    });

    aesDecrypt.addEventListener('click', function () {
        withBusy(aesDecrypt, async function () {
            try {
                var data = await postJson('aes.php', {
                    action: 'decrypt',
                    cipher: byId('aes-cipher').value,
                    key: byId('aes-key').value
                });
                byId('aes-plain').value = data.result;
                renderMeta('aes-meta', data.meta);
                showStatus('aes-status', 'success', 'تم فك التشفير بنجاح، وتم التحقق من سلامة البيانات.');
            } catch (error) {
                byId('aes-plain').value = '';
                renderMeta('aes-meta', null);
                showStatus('aes-status', 'error', error.message);
            }
        });
    });

    byId('aes-clear').addEventListener('click', function () {
        ['aes-text', 'aes-key', 'aes-cipher', 'aes-plain'].forEach(function (id) { byId(id).value = ''; });
        hideElement('aes-status');
        hideElement('aes-meta');
    });

    /* ================= مختبر RSA ================= */
    var rsaGenerate = byId('rsa-generate');
    var rsaEncrypt = byId('rsa-encrypt');
    var rsaDecrypt = byId('rsa-decrypt');

    rsaGenerate.addEventListener('click', function () {
        withBusy(rsaGenerate, async function () {
            showStatus('rsa-status', 'info', 'جارٍ توليد مفاتيح RSA-2048... قد يستغرق ذلك بضع ثوانٍ.');
            try {
                var data = await postJson('rsa.php', { action: 'generate' });
                byId('rsa-public').value = data.public_key;
                byId('rsa-private').value = data.private_key;
                byId('rsa-cipher').value = '';
                byId('rsa-plain').value = '';
                renderSteps('rsa-steps', 'rsa-steps-box', null);
                renderMeta('rsa-meta', data.meta);
                showStatus('rsa-status', 'success', 'تم توليد زوج مفاتيح جديد. المفتاح الخاص لا يُحفظ في الخادم.');
            } catch (error) {
                showStatus('rsa-status', 'error', error.message);
            }
        });
    });

    rsaEncrypt.addEventListener('click', function () {
        withBusy(rsaEncrypt, async function () {
            try {
                var data = await postJson('rsa.php', {
                    action: 'encrypt',
                    text: byId('rsa-text').value,
                    public_key: byId('rsa-public').value,
                    mode: byId('rsa-mode').value
                });
                byId('rsa-cipher').value = data.result;
                byId('rsa-plain').value = '';
                renderSteps('rsa-steps', 'rsa-steps-box', data.steps);
                renderMeta('rsa-meta', data.meta);
                showStatus('rsa-status', 'success', 'تم التشفير بنجاح.');
            } catch (error) {
                renderSteps('rsa-steps', 'rsa-steps-box', null);
                renderMeta('rsa-meta', null);
                showStatus('rsa-status', 'error', error.message);
            }
        });
    });

    rsaDecrypt.addEventListener('click', function () {
        withBusy(rsaDecrypt, async function () {
            try {
                var data = await postJson('rsa.php', {
                    action: 'decrypt',
                    cipher: byId('rsa-cipher').value,
                    private_key: byId('rsa-private').value
                });
                byId('rsa-plain').value = data.result;
                renderSteps('rsa-steps', 'rsa-steps-box', data.steps);
                renderMeta('rsa-meta', data.meta);
                showStatus('rsa-status', 'success', 'تم فك التشفير بنجاح.');
            } catch (error) {
                byId('rsa-plain').value = '';
                renderSteps('rsa-steps', 'rsa-steps-box', null);
                renderMeta('rsa-meta', null);
                showStatus('rsa-status', 'error', error.message);
            }
        });
    });

    byId('rsa-clear').addEventListener('click', function () {
        ['rsa-public', 'rsa-private', 'rsa-text', 'rsa-cipher', 'rsa-plain'].forEach(function (id) { byId(id).value = ''; });
        byId('rsa-mode').value = 'auto';
        hideElement('rsa-status');
        hideElement('rsa-meta');
        hideElement('rsa-steps-box');
    });
})();
