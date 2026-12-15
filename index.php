<?php
/**
 * index.php — الصفحة الرئيسية + واجهتا المختبرين (AES و RSA)
 * تستفيد من دوال aes.php لإنشاء الجلسة ورمز CSRF.
 */
declare(strict_types=1);

define('CIPHERZONE_INCLUDED', true); // منع aes.php من معالجة طلب API هنا
require __DIR__ . '/aes.php';

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');
header('Cache-Control: no-store');

$csrfToken = cz_csrf_token();
$opensslOk = extension_loaded('openssl');
$gcmOk     = $opensslOk && cz_gcm_supported();

/** حماية المخرجات من XSS */
function cz_h(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="<?= cz_h($csrfToken) ?>">
    <title>CipherZone | مختبر التشفير الرقمي</title>
    <meta name="description" content="مختبر تعليمي تفاعلي لتجربة التشفير المتماثل AES-256 والتشفير غير المتماثل RSA.">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="style.css">
</head>
<body>

<!-- ====================== Header ====================== -->
<header class="site-header">
    <div class="container header-inner">
        <a class="brand" href="#home" aria-label="CipherZone">
            <svg class="brand-icon" viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">
                <path d="M12 2 4 5.5v5.7c0 5 3.4 9.4 8 10.8 4.6-1.4 8-5.8 8-10.8V5.5L12 2Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
                <rect x="9" y="10.5" width="6" height="5" rx="1" fill="currentColor"/>
                <path d="M10.5 10.5V9a1.5 1.5 0 0 1 3 0v1.5" fill="none" stroke="currentColor" stroke-width="1.5"/>
            </svg>
            <span>CipherZone</span>
        </a>

        <button class="nav-toggle" id="nav-toggle" type="button" aria-expanded="false" aria-controls="main-nav" aria-label="القائمة">
            <span></span><span></span><span></span>
        </button>

        <nav class="main-nav" id="main-nav" aria-label="القائمة الرئيسية">
            <a href="#home">الرئيسية</a>
            <a href="#aes-lab">التشفير المتماثل</a>
            <a href="#rsa-lab">التشفير غير المتماثل</a>
        </nav>
    </div>
</header>

<main>

<?php if (!$opensslOk || !$gcmOk): ?>
    <div class="container">
        <div class="status status-error" role="alert" style="margin-top:1rem">
            <?php if (!$opensslOk): ?>
                امتداد OpenSSL غير مفعّل في PHP. افتح php.ini وفعّل السطر <code dir="ltr">extension=openssl</code> ثم أعد تشغيل Apache.
            <?php else: ?>
                نسخة OpenSSL الحالية لا تدعم AES-256-GCM، لذلك لن تعمل المختبرات بشكل صحيح.
            <?php endif; ?>
        </div>
    </div>
<?php endif; ?>

    <!-- ====================== Hero ====================== -->
    <section class="hero" id="home">
        <div class="container hero-inner">
            <p class="eyebrow">CipherZone</p>
            <h1>مختبر التشفير الرقمي</h1>
            <p class="hero-text">
                جرّب بنفسك كيف تعمل خوارزميات التشفير الحقيقية: شفّر نصاً عربياً، وافتحه بالمفتاح الصحيح،
                وشاهد الفرق بين التشفير المتماثل وغير المتماثل خطوة بخطوة.
            </p>
            <a class="btn btn-primary btn-lg" href="#algorithms">ابدأ التجربة</a>
        </div>
    </section>

    <!-- ====================== الخوارزميات ====================== -->
    <section class="section" id="algorithms">
        <div class="container">
            <h2 class="section-title">الخوارزميات</h2>
            <p class="section-lead">اختر الخوارزمية التي تريد تجربتها.</p>

            <div class="grid-2">
                <article class="card">
                    <span class="badge">متماثل</span>
                    <h3>AES-256</h3>
                    <p>معيار التشفير المتقدم بمفتاح 256 بت، يُستخدم في وضع GCM الذي يشفّر البيانات ويتحقق من سلامتها معاً.</p>
                    <ul class="facts">
                        <li><strong>نوع التشفير:</strong> متماثل (Symmetric)</li>
                        <li><strong>المفتاح:</strong> مفتاح سري واحد للتشفير وفك التشفير</li>
                    </ul>
                    <a class="btn btn-primary" href="#aes-lab">الانتقال إلى مختبر AES</a>
                </article>

                <article class="card">
                    <span class="badge badge-blue">غير متماثل</span>
                    <h3>RSA</h3>
                    <p>خوارزمية تعتمد على زوج مفاتيح: عام للتشفير وخاص لفك التشفير، مع دعم التشفير الهجين للنصوص الطويلة.</p>
                    <ul class="facts">
                        <li><strong>نوع التشفير:</strong> غير متماثل (Asymmetric)</li>
                        <li><strong>المفاتيح:</strong> مفتاح عام ومفتاح خاص (2048 بت)</li>
                    </ul>
                    <a class="btn btn-primary" href="#rsa-lab">الانتقال إلى مختبر RSA</a>
                </article>
            </div>
        </div>
    </section>

    <!-- ====================== المقارنة ====================== -->
    <section class="section section-alt" id="comparison">
        <div class="container">
            <h2 class="section-title">المقارنة بين AES و RSA</h2>
            <div class="table-wrap">
                <table class="compare">
                    <thead>
                        <tr><th>وجه المقارنة</th><th>AES-256</th><th>RSA</th></tr>
                    </thead>
                    <tbody>
                        <tr>
                            <th scope="row">نوع التشفير</th>
                            <td>متماثل (Symmetric)</td>
                            <td>غير متماثل (Asymmetric)</td>
                        </tr>
                        <tr>
                            <th scope="row">المفاتيح المستخدمة</th>
                            <td>مفتاح سري واحد مشترك</td>
                            <td>مفتاح عام ومفتاح خاص</td>
                        </tr>
                        <tr>
                            <th scope="row">آلية التشفير</th>
                            <td>خلط البيانات على كتل بعدة جولات باستخدام المفتاح السري، مع IV عشوائي</td>
                            <td>عمليات رياضية على أعداد كبيرة باستخدام المفتاح العام (مع تعبئة OAEP)</td>
                        </tr>
                        <tr>
                            <th scope="row">آلية فك التشفير</th>
                            <td>باستخدام المفتاح السري نفسه</td>
                            <td>باستخدام المفتاح الخاص المقابل فقط</td>
                        </tr>
                        <tr>
                            <th scope="row">الاستخدامات</th>
                            <td>تشفير الملفات والبيانات الكبيرة والاتصالات بسرعة عالية</td>
                            <td>تبادل المفاتيح، التوقيعات الرقمية، وتشفير مفتاح AES ضمن التشفير الهجين</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
    </section>

    <!-- ====================== مختبر AES ====================== -->
    <section class="section" id="aes-lab">
        <div class="container">
            <h2 class="section-title">مختبر التشفير المتماثل (AES-256-GCM)</h2>
            <p class="section-lead">أدخل نصاً ومفتاحاً سرياً (8 أحرف فأكثر) ثم اضغط «تشفير». لفك التشفير استخدم المفتاح نفسه.</p>

            <div class="panel">
                <div id="aes-status" class="status" role="status" aria-live="polite" hidden></div>

                <div class="field">
                    <label for="aes-text">النص المراد تشفيره</label>
                    <textarea id="aes-text" rows="4" maxlength="40000" placeholder="اكتب النص هنا، مثلاً: مرحباً بكم في CipherZone"></textarea>
                </div>

                <div class="field">
                    <label for="aes-key">المفتاح السري</label>
                    <div class="input-row">
                        <input type="password" id="aes-key" maxlength="256" autocomplete="off" placeholder="8 أحرف على الأقل">
                        <button type="button" class="btn btn-ghost" data-toggle-password="aes-key">إظهار</button>
                    </div>
                </div>

                <div class="actions">
                    <button type="button" class="btn btn-primary" id="aes-encrypt">تشفير</button>
                    <button type="button" class="btn btn-secondary" id="aes-decrypt">فك التشفير</button>
                    <button type="button" class="btn btn-ghost" id="aes-clear">مسح الحقول</button>
                </div>

                <div class="grid-2">
                    <div class="field">
                        <label for="aes-cipher">النص المشفر (Base64) — يمكنك لصق نص مشفر هنا لفكه</label>
                        <textarea id="aes-cipher" class="mono" dir="ltr" rows="6" spellcheck="false"></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="aes-cipher" data-status="aes-status">نسخ النص المشفر</button>
                    </div>
                    <div class="field">
                        <label for="aes-plain">النص بعد فك التشفير</label>
                        <textarea id="aes-plain" rows="6" readonly></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="aes-plain" data-status="aes-status">نسخ النص المستعاد</button>
                    </div>
                </div>

                <dl id="aes-meta" class="meta" hidden></dl>
            </div>
        </div>
    </section>

    <!-- ====================== مختبر RSA ====================== -->
    <section class="section section-alt" id="rsa-lab">
        <div class="container">
            <h2 class="section-title">مختبر التشفير غير المتماثل (RSA-2048)</h2>
            <p class="section-lead">ولّد زوج مفاتيح، ثم شفّر بالمفتاح العام وفك التشفير بالمفتاح الخاص. النصوص الطويلة تُشفَّر تلقائياً بالنمط الهجين.</p>

            <div class="panel">
                <div id="rsa-status" class="status" role="status" aria-live="polite" hidden></div>

                <h3 class="step-title">1) المفاتيح</h3>
                <div class="actions">
                    <button type="button" class="btn btn-primary" id="rsa-generate">توليد مفاتيح جديدة</button>
                </div>
                <div class="grid-2">
                    <div class="field">
                        <label for="rsa-public">المفتاح العام (Public Key)</label>
                        <textarea id="rsa-public" class="mono" dir="ltr" rows="8" spellcheck="false" placeholder="اضغط «توليد مفاتيح جديدة»"></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="rsa-public" data-status="rsa-status">نسخ المفتاح العام</button>
                    </div>
                    <div class="field">
                        <label for="rsa-private">المفتاح الخاص (Private Key) — لا تشاركه مع أحد</label>
                        <textarea id="rsa-private" class="mono" dir="ltr" rows="8" spellcheck="false" placeholder="اضغط «توليد مفاتيح جديدة»"></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="rsa-private" data-status="rsa-status">نسخ المفتاح الخاص</button>
                    </div>
                </div>

                <h3 class="step-title">2) التشفير</h3>
                <div class="field">
                    <label for="rsa-text">النص المراد تشفيره</label>
                    <textarea id="rsa-text" rows="4" maxlength="40000" placeholder="اكتب نصاً قصيراً أو طويلاً"></textarea>
                </div>
                <div class="field">
                    <label for="rsa-mode">نمط التشفير</label>
                    <select id="rsa-mode">
                        <option value="auto">تلقائي (مباشر للنص القصير، هجين للنص الطويل)</option>
                        <option value="direct">RSA-OAEP مباشر (حتى 214 بايت)</option>
                        <option value="hybrid">هجين: RSA + AES-256-GCM</option>
                    </select>
                </div>
                <div class="actions">
                    <button type="button" class="btn btn-primary" id="rsa-encrypt">تشفير بالمفتاح العام</button>
                    <button type="button" class="btn btn-secondary" id="rsa-decrypt">فك التشفير بالمفتاح الخاص</button>
                    <button type="button" class="btn btn-ghost" id="rsa-clear">مسح الحقول</button>
                </div>

                <div class="grid-2">
                    <div class="field">
                        <label for="rsa-cipher">النص المشفر (Base64)</label>
                        <textarea id="rsa-cipher" class="mono" dir="ltr" rows="6" spellcheck="false"></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="rsa-cipher" data-status="rsa-status">نسخ النص المشفر</button>
                    </div>
                    <div class="field">
                        <label for="rsa-plain">النص المستعاد</label>
                        <textarea id="rsa-plain" rows="6" readonly></textarea>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy="rsa-plain" data-status="rsa-status">نسخ النص المستعاد</button>
                    </div>
                </div>

                <div id="rsa-steps-box" class="steps-box" hidden>
                    <h4>خطوات العملية</h4>
                    <ol id="rsa-steps"></ol>
                </div>
                <dl id="rsa-meta" class="meta" hidden></dl>
            </div>
        </div>
    </section>

</main>

<!-- ====================== Footer ====================== -->
<footer class="site-footer">
    <div class="container footer-inner">
        <strong>CipherZone</strong>
        <p>مختبر تعليمي تفاعلي لخوارزميات التشفير AES-256 وRSA، مبني بـ PHP وHTML وCSS وJavaScript.</p>
        <small>© <?= date('Y') ?> مشروع CipherZone — جميع الحقوق محفوظة للأغراض التعليمية.</small>
    </div>
</footer>

<script src="script.js"></script>
</body>
</html>
