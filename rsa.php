<?php
/**
 * rsa.php — التشفير غير المتماثل RSA-2048 (OAEP) والتشفير الهجين
 *
 * العمليات (حقل action في طلب POST):
 *   generate : توليد زوج مفاتيح RSA بحجم 2048 بت
 *   encrypt  : تشفير بالمفتاح العام (مباشر RSA-OAEP أو هجين RSA + AES-GCM)
 *   decrypt  : فك التشفير بالمفتاح الخاص
 *
 * التشفير الهجين للنصوص الطويلة:
 *   1) توليد مفتاح AES-256 عشوائي
 *   2) تشفير النص بـ AES-256-GCM
 *   3) تشفير مفتاح AES بـ RSA-OAEP (المفتاح العام)
 *   عند فك التشفير: نفك مفتاح AES بالمفتاح الخاص ثم نفك النص.
 */
declare(strict_types=1);

// نمنع aes.php من معالجة الطلب لأننا سنعالجه هنا، ونستفيد من دواله المشتركة.
define('CIPHERZONE_INCLUDED', true);
require __DIR__ . '/aes.php';

const CZ_RSA_BITS          = 2048;
const CZ_OAEP_OVERHEAD     = 42;    // OAEP مع SHA-1: الحد الأقصى = حجم المفتاح بالبايت − 42
const CZ_ENVELOPE_VERSION  = 1;

/* ------------------------------------------------------------------ */
/* إعداد OpenSSL على ويندوز/XAMPP                                       */
/* ------------------------------------------------------------------ */

/**
 * يبني قائمة بالمسارات المحتملة لملف openssl.cnf اعتماداً على موقع PHP الفعلي
 * (لا نفترض مساراً ثابتاً)، ثم يُبقي الملفات الموجودة والقابلة للقراءة فقط.
 */
function cz_rsa_config_candidates(): array
{
    $paths = [];

    $fromEnv = getenv('OPENSSL_CONF');
    if (is_string($fromEnv) && $fromEnv !== '') {
        $paths[] = $fromEnv;
    }

    $phpDir = dirname(PHP_BINARY); // مع Apache قد يكون مجلد apache\bin
    $paths[] = $phpDir . '/extras/ssl/openssl.cnf';
    $paths[] = $phpDir . '/../php/extras/ssl/openssl.cnf';
    $paths[] = $phpDir . '/../../php/extras/ssl/openssl.cnf';
    $paths[] = $phpDir . '/../conf/openssl.cnf';
    $paths[] = $phpDir . '/../../apache/conf/openssl.cnf';
    $paths[] = $phpDir . '/openssl.cnf';

    $extDir = ini_get('extension_dir');
    if (is_string($extDir) && $extDir !== '') {
        $paths[] = dirname($extDir) . '/extras/ssl/openssl.cnf';
    }

    // مسارات XAMPP الشائعة كاحتياط أخير
    $paths[] = 'C:/xampp/php/extras/ssl/openssl.cnf';
    $paths[] = 'C:/xampp/apache/conf/openssl.cnf';
    $paths[] = 'C:/xampp/apache/bin/openssl.cnf';
    // لينكس/ماك (للاختبار خارج ويندوز)
    $paths[] = '/etc/ssl/openssl.cnf';
    $paths[] = '/usr/lib/ssl/openssl.cnf';

    $found = [];
    foreach ($paths as $path) {
        if (@is_file($path) && @is_readable($path)) {
            $real = realpath($path);
            $found[$real !== false ? $real : $path] = true;
        }
    }
    return array_keys($found);
}

/**
 * يولّد زوج مفاتيح RSA-2048. يجرب كل ملف إعدادات مرشح (تمريره عبر خيار config
 * أكثر ثباتاً من putenv)، ثم يجرب بدون ملف إعدادات.
 * يعيد [privatePem, publicPem]، أو يرمي استثناءً برسالة آمنة.
 */
function cz_rsa_generate(): array
{
    $attempts   = cz_rsa_config_candidates();
    $attempts[] = null; // محاولة أخيرة بدون ملف إعدادات

    foreach ($attempts as $configPath) {
        $options = [
            'private_key_bits' => CZ_RSA_BITS,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'digest_alg'       => 'sha256',
        ];
        if ($configPath !== null) {
            $options['config'] = $configPath;
        }

        cz_drain_openssl_errors();
        $keyResource = @openssl_pkey_new($options);
        if ($keyResource === false) {
            continue;
        }

        $privatePem = '';
        if (!@openssl_pkey_export($keyResource, $privatePem, null, $options)) {
            continue;
        }

        $details = openssl_pkey_get_details($keyResource);
        if (!is_array($details) || empty($details['key'])) {
            continue;
        }

        return [$privatePem, (string) $details['key']];
    }

    // نسجل السبب في سجل الخادم فقط ولا نعرضه للمستخدم
    $reasons = [];
    while (($msg = openssl_error_string()) !== false) {
        $reasons[] = $msg;
    }
    error_log('CipherZone RSA keygen failed: ' . implode(' | ', $reasons));

    throw new CzUserError(
        'تعذّر توليد مفاتيح RSA على هذا الخادم. تأكد من تفعيل امتداد OpenSSL '
        . 'وأن ملف openssl.cnf موجود، ثم أعد تشغيل Apache (راجع تعليمات التشغيل).'
    );
}

/* ------------------------------------------------------------------ */
/* تحميل المفاتيح والتحقق منها                                         */
/* ------------------------------------------------------------------ */

function cz_normalize_pem($value, string $label): string
{
    if (!is_string($value) || trim($value) === '') {
        throw new CzUserError('الرجاء إدخال ' . $label . '.');
    }
    if (strlen($value) > 20000) {
        throw new CzUserError($label . ' كبير جداً.');
    }
    return trim(str_replace("\r\n", "\n", $value));
}

/** يحمّل المفتاح العام ويعيد [المفتاح، حجمه بالبايت]. */
function cz_load_public_key($value): array
{
    $pem = cz_normalize_pem($value, 'المفتاح العام');
    if (strpos($pem, 'PRIVATE KEY') !== false) {
        throw new CzUserError('هذا مفتاح خاص؛ ضعه في حقل المفتاح الخاص، وأدخل هنا المفتاح العام.');
    }

    $key = @openssl_pkey_get_public($pem);
    cz_drain_openssl_errors();
    if ($key === false) {
        throw new CzUserError('المفتاح العام غير صالح. تأكد من نسخه كاملاً بما فيه سطرا BEGIN وEND.');
    }

    $details = openssl_pkey_get_details($key);
    if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || ($details['bits'] ?? 0) < 2048) {
        throw new CzUserError('المفتاح ليس مفتاح RSA بحجم 2048 بت أو أكثر.');
    }
    return [$key, intdiv((int) $details['bits'], 8)];
}

function cz_load_private_key($value)
{
    $pem = cz_normalize_pem($value, 'المفتاح الخاص');
    if (strpos($pem, 'PRIVATE KEY') === false) {
        throw new CzUserError('المفتاح الخاص غير صالح. تأكد من نسخه كاملاً بما فيه سطرا BEGIN وEND.');
    }

    $key = @openssl_pkey_get_private($pem);
    cz_drain_openssl_errors();
    if ($key === false) {
        throw new CzUserError('المفتاح الخاص غير صالح أو تالف.');
    }

    $details = openssl_pkey_get_details($key);
    if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
        throw new CzUserError('المفتاح ليس مفتاح RSA.');
    }
    return $key;
}

/* ------------------------------------------------------------------ */
/* RSA-OAEP                                                            */
/* ------------------------------------------------------------------ */

function cz_rsa_encrypt_raw(string $data, $publicKey): string
{
    $encrypted = '';
    if (!openssl_public_encrypt($data, $encrypted, $publicKey, OPENSSL_PKCS1_OAEP_PADDING)) {
        cz_drain_openssl_errors();
        throw new RuntimeException('RSA-OAEP encryption failed');
    }
    return $encrypted;
}

/** يعيد النص المفكوك أو false عند الفشل (مفتاح غير مطابق/بيانات تالفة). */
function cz_rsa_decrypt_raw(string $data, $privateKey)
{
    $plain = '';
    if (!openssl_private_decrypt($data, $plain, $privateKey, OPENSSL_PKCS1_OAEP_PADDING)) {
        cz_drain_openssl_errors();
        return false;
    }
    return $plain;
}

/* ------------------------------------------------------------------ */
/* الظرف (Envelope): يجمع كل أجزاء الناتج في نص Base64 واحد           */
/* ------------------------------------------------------------------ */

function cz_pack_envelope(array $envelope): string
{
    return base64_encode((string) json_encode($envelope, JSON_UNESCAPED_SLASHES));
}

/** يفك الظرف ويتحقق من بنيته. */
function cz_unpack_envelope(string $base64): array
{
    $json     = base64_decode($base64, true);
    $envelope = is_string($json) ? json_decode($json, true) : null;

    if (!is_array($envelope)
        || ($envelope['v'] ?? null) !== CZ_ENVELOPE_VERSION
        || !in_array($envelope['mode'] ?? null, ['direct', 'hybrid'], true)) {
        throw new CzUserError('صيغة النص المشفر غير صحيحة أو أن البيانات تالفة.');
    }
    return $envelope;
}

function cz_decode_field(array $envelope, string $field, ?int $expectedLength = null): string
{
    $value   = $envelope[$field] ?? null;
    $decoded = is_string($value) ? base64_decode($value, true) : false;
    if ($decoded === false || $decoded === '' || ($expectedLength !== null && strlen($decoded) !== $expectedLength)) {
        throw new CzUserError('صيغة النص المشفر غير صحيحة أو أن البيانات تالفة.');
    }
    return $decoded;
}

/* ------------------------------------------------------------------ */
/* معالجة الطلبات                                                      */
/* ------------------------------------------------------------------ */

function cz_rsa_do_generate(): void
{
    [$privatePem, $publicPem] = cz_rsa_generate();
    cz_json_out([
        'ok'          => true,
        'private_key' => $privatePem,
        'public_key'  => $publicPem,
        'meta'        => [
            ['الخوارزمية', 'RSA'],
            ['حجم المفتاح', CZ_RSA_BITS . ' بت'],
            ['التعبئة (Padding)', 'OAEP'],
        ],
    ]);
}

function cz_rsa_do_encrypt(array $data): void
{
    $plain = cz_clean_text($data['text'] ?? null, 'النص المراد تشفيره');
    [$publicKey, $keyBytes] = cz_load_public_key($data['public_key'] ?? null);

    $mode = $data['mode'] ?? 'auto';
    if (!in_array($mode, ['auto', 'direct', 'hybrid'], true)) {
        throw new CzUserError('نمط التشفير غير معروف.');
    }

    $maxDirect = $keyBytes - CZ_OAEP_OVERHEAD; // 214 بايت لمفتاح 2048 بت
    if ($mode === 'auto') {
        $mode = strlen($plain) <= $maxDirect ? 'direct' : 'hybrid';
    }

    if ($mode === 'direct') {
        if (strlen($plain) > $maxDirect) {
            throw new CzUserError(
                'النص أطول من الحد الذي يستطيع RSA تشفيره مباشرة (' . $maxDirect
                . ' بايت). استخدم النمط الهجين أو النمط التلقائي.'
            );
        }
        $encrypted = cz_rsa_encrypt_raw($plain, $publicKey);
        $packed    = cz_pack_envelope([
            'v'    => CZ_ENVELOPE_VERSION,
            'mode' => 'direct',
            'data' => base64_encode($encrypted),
        ]);
        $steps = [
            'تم تشفير النص مباشرة باستخدام RSA-OAEP والمفتاح العام.',
            'حجم النص الأصلي: ' . strlen($plain) . ' بايت (الحد الأقصى للتشفير المباشر: ' . $maxDirect . ' بايت).',
            'حجم الناتج بعد RSA: ' . strlen($encrypted) . ' بايت.',
        ];
    } else {
        $aesKey = random_bytes(32); // 1) مفتاح AES-256 عشوائي لهذه الرسالة فقط
        [$iv, $tag, $ciphertext] = cz_gcm_encrypt($plain, $aesKey); // 2) تشفير النص
        $encryptedKey = cz_rsa_encrypt_raw($aesKey, $publicKey);     // 3) تشفير مفتاح AES بـ RSA-OAEP

        $packed = cz_pack_envelope([
            'v'    => CZ_ENVELOPE_VERSION,
            'mode' => 'hybrid',
            'ek'   => base64_encode($encryptedKey),
            'iv'   => base64_encode($iv),
            'tag'  => base64_encode($tag),
            'ct'   => base64_encode($ciphertext),
        ]);
        $steps = [
            '1) تم توليد مفتاح AES-256 عشوائي (32 بايت) لهذه الرسالة.',
            '2) تم تشفير النص (' . strlen($plain) . ' بايت) باستخدام AES-256-GCM مع IV عشوائي.',
            '3) تم تشفير مفتاح AES باستخدام RSA-OAEP والمفتاح العام (الناتج ' . strlen($encryptedKey) . ' بايت).',
            '4) تم تجميع المفتاح المشفر وIV ووسم GCM والنص المشفر في نص Base64 واحد.',
        ];
    }

    cz_json_out([
        'ok'     => true,
        'result' => $packed,
        'steps'  => $steps,
        'meta'   => [
            ['نمط التشفير', $mode === 'direct' ? 'RSA-OAEP مباشر' : 'هجين (RSA-OAEP + AES-256-GCM)'],
            ['طول الناتج (Base64)', strlen($packed) . ' حرف'],
        ],
    ]);
}

function cz_rsa_do_decrypt(array $data): void
{
    $privateKey = cz_load_private_key($data['private_key'] ?? null);
    $packed     = cz_clean_base64_input($data['cipher'] ?? null, 'النص المشفر');
    $envelope   = cz_unpack_envelope($packed);

    $wrongKeyMessage = 'فشل فك التشفير: المفتاح الخاص لا يطابق المفتاح العام المستخدم في التشفير، أو أن البيانات تالفة.';

    if ($envelope['mode'] === 'direct') {
        $encrypted = cz_decode_field($envelope, 'data');
        $plain     = cz_rsa_decrypt_raw($encrypted, $privateKey);
        if ($plain === false) {
            throw new CzUserError($wrongKeyMessage);
        }
        $steps = ['تم فك التشفير مباشرة باستخدام RSA-OAEP والمفتاح الخاص.'];
    } else {
        $encryptedKey = cz_decode_field($envelope, 'ek');
        $iv           = cz_decode_field($envelope, 'iv', CZ_IV_BYTES);
        $tag          = cz_decode_field($envelope, 'tag', CZ_TAG_BYTES);
        $ciphertext   = cz_decode_field($envelope, 'ct');

        $aesKey = cz_rsa_decrypt_raw($encryptedKey, $privateKey);   // 1) فك مفتاح AES
        if ($aesKey === false || strlen($aesKey) !== 32) {
            throw new CzUserError($wrongKeyMessage);
        }
        $plain = cz_gcm_decrypt($ciphertext, $aesKey, $iv, $tag);   // 2) فك النص
        if ($plain === false) {
            throw new CzUserError('فشل التحقق من سلامة النص: البيانات تم تعديلها أو تالفة.');
        }
        $steps = [
            '1) تم فك تشفير مفتاح AES باستخدام RSA-OAEP والمفتاح الخاص.',
            '2) تم فك تشفير النص باستخدام AES-256-GCM بعد نجاح التحقق من وسم السلامة.',
            '3) تم استرجاع النص الأصلي (' . strlen($plain) . ' بايت).',
        ];
    }

    cz_json_out([
        'ok'     => true,
        'result' => $plain,
        'steps'  => $steps,
        'meta'   => [
            ['نمط فك التشفير', $envelope['mode'] === 'direct' ? 'RSA-OAEP مباشر' : 'هجين (RSA-OAEP + AES-256-GCM)'],
            ['طول النص المستعاد', strlen($plain) . ' بايت'],
        ],
    ]);
}

function cz_handle_rsa_request(): void
{
    $data = cz_api_bootstrap();

    try {
        if (!function_exists('openssl_pkey_new') || !function_exists('openssl_public_encrypt')) {
            throw new CzUserError('دوال RSA غير متوفرة؛ فعّل امتداد OpenSSL في PHP.');
        }
        if (!cz_gcm_supported()) {
            throw new CzUserError('نسخة OpenSSL الحالية لا تدعم AES-256-GCM المطلوب للتشفير الهجين.');
        }

        $action = $data['action'] ?? '';
        if ($action === 'generate') {
            cz_rsa_do_generate();
        } elseif ($action === 'encrypt') {
            cz_rsa_do_encrypt($data);
        } elseif ($action === 'decrypt') {
            cz_rsa_do_decrypt($data);
        }

        throw new CzUserError('العملية المطلوبة غير معروفة.');
    } catch (CzUserError $e) {
        cz_fail($e->getMessage(), 422);
    } catch (Throwable $e) {
        error_log('CipherZone RSA error: ' . $e->getMessage()); // التفاصيل في سجل الخادم فقط
        cz_fail('حدث خطأ داخلي أثناء المعالجة. حاول مرة أخرى.', 500);
    }
}

cz_handle_rsa_request();
