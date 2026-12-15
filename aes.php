<?php
/**
 * aes.php — التشفير المتماثل AES-256-GCM
 *
 * هذا الملف يؤدي دورين:
 *  1) نقطة اتصال (API) لمختبر AES: يستقبل طلبات POST بصيغة JSON ويرد بـ JSON.
 *  2) مكتبة دوال مشتركة (الجلسة، CSRF، التحقق من المدخلات، AES-GCM)
 *     يستخدمها أيضاً index.php و rsa.php.
 *
 * صيغة النص المشفر (Base64 لسلسلة بايتات):
 *   [1 بايت: الإصدار][16 بايت: salt][12 بايت: IV][16 بايت: وسم GCM][بقية البايتات: النص المشفر]
 */
declare(strict_types=1);

const CZ_AES_VERSION    = 1;        // رقم إصدار الصيغة
const CZ_PBKDF2_ROUNDS  = 100000;   // عدد دورات اشتقاق المفتاح
const CZ_SALT_BYTES     = 16;
const CZ_IV_BYTES       = 12;       // الطول القياسي لـ IV في وضع GCM
const CZ_TAG_BYTES      = 16;       // وسم التحقق من السلامة
const CZ_MAX_TEXT_BYTES = 100000;   // أقصى حجم للنص المدخل

/** استثناء يحمل رسالة آمنة (بالعربية) يمكن عرضها للمستخدم. */
class CzUserError extends Exception
{
}

/* ------------------------------------------------------------------ */
/* الجلسة وحماية CSRF                                                  */
/* ------------------------------------------------------------------ */

function cz_start_session(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_start();
    }
}

/** ينشئ رمز CSRF للجلسة (إن لم يوجد) ويعيده. */
function cz_csrf_token(): string
{
    cz_start_session();
    if (empty($_SESSION['cz_csrf']) || !is_string($_SESSION['cz_csrf'])) {
        $_SESSION['cz_csrf'] = bin2hex(random_bytes(32));
    }
    $token = $_SESSION['cz_csrf'];
    session_write_close(); // تحرير قفل الجلسة
    return $token;
}

/* ------------------------------------------------------------------ */
/* دوال مساعدة للـ API                                                 */
/* ------------------------------------------------------------------ */

/** يطبع استجابة JSON وينهي التنفيذ. */
function cz_json_out(array $data, int $status = 200): void
{
    http_response_code($status);
    echo json_encode(
        $data,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
    );
    exit;
}

function cz_fail(string $message, int $status): void
{
    cz_json_out(['ok' => false, 'error' => $message], $status);
}

/** هل يدعم OpenSSL المثبّت وضع AES-256-GCM؟ */
function cz_gcm_supported(): bool
{
    if (!function_exists('openssl_get_cipher_methods')) {
        return false;
    }
    return in_array('aes-256-gcm', array_map('strtolower', openssl_get_cipher_methods()), true);
}

/** إفراغ طابور أخطاء OpenSSL حتى لا تتراكم بين الطلبات. */
function cz_drain_openssl_errors(): void
{
    if (function_exists('openssl_error_string')) {
        while (openssl_error_string() !== false) {
            // تفريغ فقط
        }
    }
}

/**
 * التحقق العام من أي طلب API: POST فقط، رمز CSRF، JSON صالح، وجود OpenSSL.
 * يعيد البيانات المرسلة كمصفوفة.
 */
function cz_api_bootstrap(): array
{
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');

    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        cz_fail('الطلب غير مسموح. يُسمح بطريقة POST فقط.', 405);
    }

    cz_start_session();
    $expected = $_SESSION['cz_csrf'] ?? '';
    session_write_close();
    $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!is_string($expected) || $expected === '' || !is_string($sent) || !hash_equals($expected, $sent)) {
        cz_fail('انتهت صلاحية الجلسة أو الطلب غير موثوق. أعد تحميل الصفحة وحاول مجدداً.', 403);
    }

    $raw  = file_get_contents('php://input', false, null, 0, 400000);
    $data = json_decode(is_string($raw) ? $raw : '', true);
    if (!is_array($data)) {
        cz_fail('البيانات المرسلة غير صالحة.', 400);
    }

    if (!extension_loaded('openssl') || !function_exists('openssl_encrypt')) {
        cz_fail('امتداد OpenSSL غير مفعّل في PHP. فعّله من ملف php.ini ثم أعد تشغيل Apache.', 500);
    }

    return $data;
}

/* ------------------------------------------------------------------ */
/* التحقق من المدخلات                                                  */
/* ------------------------------------------------------------------ */

/** يتحقق من النص (ليس فارغاً، UTF-8، حجم مقبول). */
function cz_clean_text($value, string $label): string
{
    if (!is_string($value)) {
        throw new CzUserError('المدخل «' . $label . '» غير صالح.');
    }
    if (trim($value) === '') {
        throw new CzUserError('الرجاء إدخال ' . $label . '.');
    }
    if (strlen($value) > CZ_MAX_TEXT_BYTES) {
        throw new CzUserError('المدخل «' . $label . '» كبير جداً (الحد الأقصى ' . CZ_MAX_TEXT_BYTES . ' بايت).');
    }
    if (preg_match('//u', $value) !== 1) {
        throw new CzUserError('المدخل «' . $label . '» يحتوي على ترميز غير صالح. استخدم UTF-8.');
    }
    return $value;
}

/** يتحقق من المفتاح السري؛ عند التشفير نشترط 8 أحرف على الأقل. */
function cz_clean_password($value, bool $enforceMinimum): string
{
    if (!is_string($value) || $value === '') {
        throw new CzUserError('الرجاء إدخال المفتاح السري.');
    }
    if (strlen($value) > 256) {
        throw new CzUserError('المفتاح السري طويل جداً (الحد الأقصى 256 بايت).');
    }
    if ($enforceMinimum && strlen($value) < 8) {
        throw new CzUserError('المفتاح السري قصير؛ استخدم 8 أحرف على الأقل.');
    }
    return $value;
}

/** يزيل المسافات وفواصل الأسطر من نص Base64 الملصوق. */
function cz_clean_base64_input($value, string $label): string
{
    if (!is_string($value)) {
        throw new CzUserError('المدخل «' . $label . '» غير صالح.');
    }
    $clean = preg_replace('/\s+/', '', $value);
    if ($clean === null || $clean === '') {
        throw new CzUserError('الرجاء إدخال ' . $label . '.');
    }
    if (strlen($clean) > 400000) {
        throw new CzUserError('المدخل «' . $label . '» كبير جداً.');
    }
    return $clean;
}

/* ------------------------------------------------------------------ */
/* AES-256-GCM (مستوى منخفض) — يُستخدم أيضاً في التشفير الهجين        */
/* ------------------------------------------------------------------ */

/** يشفّر النص بمفتاح 32 بايت. يعيد [iv, tag, ciphertext]. */
function cz_gcm_encrypt(string $plain, string $key): array
{
    $iv  = random_bytes(CZ_IV_BYTES); // IV عشوائي جديد لكل عملية
    $tag = '';
    $ciphertext = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', CZ_TAG_BYTES);
    if ($ciphertext === false || strlen($tag) !== CZ_TAG_BYTES) {
        cz_drain_openssl_errors();
        throw new RuntimeException('AES-GCM encryption failed');
    }
    return [$iv, $tag, $ciphertext];
}

/** يفك التشفير؛ يعيد النص أو false عند فشل التحقق (مفتاح خاطئ/بيانات معدلة). */
function cz_gcm_decrypt(string $ciphertext, string $key, string $iv, string $tag)
{
    $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    cz_drain_openssl_errors();
    return $plain;
}

/* ------------------------------------------------------------------ */
/* AES بكلمة سر (للمختبر المتماثل)                                     */
/* ------------------------------------------------------------------ */

/** اشتقاق مفتاح 256 بت من كلمة السر باستخدام PBKDF2-SHA256 مع salt عشوائي. */
function cz_derive_key(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, CZ_PBKDF2_ROUNDS, 32, true);
}

function cz_aes_encrypt_text(string $plain, string $password): string
{
    $salt = random_bytes(CZ_SALT_BYTES);
    $key  = cz_derive_key($password, $salt);
    [$iv, $tag, $ciphertext] = cz_gcm_encrypt($plain, $key);
    return base64_encode(chr(CZ_AES_VERSION) . $salt . $iv . $tag . $ciphertext);
}

function cz_aes_decrypt_text(string $base64, string $password): string
{
    $raw = base64_decode($base64, true);
    $minimum = 1 + CZ_SALT_BYTES + CZ_IV_BYTES + CZ_TAG_BYTES + 1;
    if ($raw === false || strlen($raw) < $minimum || ord($raw[0]) !== CZ_AES_VERSION) {
        throw new CzUserError('صيغة النص المشفر غير صحيحة أو أن البيانات تالفة.');
    }

    $salt       = substr($raw, 1, CZ_SALT_BYTES);
    $iv         = substr($raw, 1 + CZ_SALT_BYTES, CZ_IV_BYTES);
    $tag        = substr($raw, 1 + CZ_SALT_BYTES + CZ_IV_BYTES, CZ_TAG_BYTES);
    $ciphertext = substr($raw, 1 + CZ_SALT_BYTES + CZ_IV_BYTES + CZ_TAG_BYTES);

    $key   = cz_derive_key($password, $salt);
    $plain = cz_gcm_decrypt($ciphertext, $key, $iv, $tag);
    if ($plain === false) {
        throw new CzUserError('فشل فك التشفير: المفتاح السري غير صحيح أو أن النص المشفر تم تعديله.');
    }
    return $plain;
}

/* ------------------------------------------------------------------ */
/* معالجة طلبات مختبر AES                                              */
/* ------------------------------------------------------------------ */

function cz_handle_aes_request(): void
{
    $data = cz_api_bootstrap();

    try {
        if (!cz_gcm_supported()) {
            throw new CzUserError('نسخة OpenSSL الحالية لا تدعم AES-256-GCM.');
        }

        $action = $data['action'] ?? '';

        if ($action === 'encrypt') {
            $plain    = cz_clean_text($data['text'] ?? null, 'النص المراد تشفيره');
            $password = cz_clean_password($data['key'] ?? null, true);
            $packed   = cz_aes_encrypt_text($plain, $password);

            cz_json_out([
                'ok'     => true,
                'result' => $packed,
                'meta'   => [
                    ['الخوارزمية', 'AES-256-GCM'],
                    ['اشتقاق المفتاح', 'PBKDF2-SHA256 × ' . CZ_PBKDF2_ROUNDS . ' دورة'],
                    ['طول المفتاح', '256 بت'],
                    ['IV عشوائي', (CZ_IV_BYTES * 8) . ' بت'],
                    ['وسم التحقق (Tag)', (CZ_TAG_BYTES * 8) . ' بت'],
                    ['طول النص الأصلي', strlen($plain) . ' بايت'],
                    ['طول الناتج (Base64)', strlen($packed) . ' حرف'],
                ],
            ]);
        }

        if ($action === 'decrypt') {
            $packed   = cz_clean_base64_input($data['cipher'] ?? null, 'النص المشفر');
            $password = cz_clean_password($data['key'] ?? null, false);
            $plain    = cz_aes_decrypt_text($packed, $password);

            cz_json_out([
                'ok'     => true,
                'result' => $plain,
                'meta'   => [
                    ['الخوارزمية', 'AES-256-GCM'],
                    ['التحقق من السلامة', 'تم بنجاح (الوسم مطابق)'],
                    ['طول النص المستعاد', strlen($plain) . ' بايت'],
                ],
            ]);
        }

        throw new CzUserError('العملية المطلوبة غير معروفة.');
    } catch (CzUserError $e) {
        cz_fail($e->getMessage(), 422);
    } catch (Throwable $e) {
        error_log('CipherZone AES error: ' . $e->getMessage()); // التفاصيل في سجل الخادم فقط
        cz_fail('حدث خطأ داخلي أثناء المعالجة. حاول مرة أخرى.', 500);
    }
}

// عند استدعاء aes.php مباشرة نعالج الطلب؛ وعند تضمينه من ملف آخر نكتفي بالدوال.
if (!defined('CIPHERZONE_INCLUDED')) {
    cz_handle_aes_request();
}
