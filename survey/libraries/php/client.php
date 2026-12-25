<?php
// A new Laravel project with only its .env values changed, and mysqli. php client.php CASE PORT
[$name, $port] = [$argv[1], $argv[2]];
[$host, $password, $authority] = ['server.test', getenv('PASSWORD'), getenv('AUTHORITY')];

$database = ['DB_HOST' => $host, 'DB_PORT' => $port, 'DB_DATABASE' => 'db', 'DB_USERNAME' => 'app', 'DB_PASSWORD' => $password];
$postgres = ['DB_CONNECTION' => 'pgsql'] + $database;
$mail = ['MAIL_MAILER' => 'smtp', 'MAIL_HOST' => $host, 'MAIL_PORT' => $port, 'MAIL_USERNAME' => 'app', 'MAIL_PASSWORD' => $password];
$settings = [
    'laravel-mail-default' => $mail,
    'laravel-mail-fixed' => $mail,
    'laravel-pg-default' => $postgres,
    'laravel-pg-require' => $postgres + ['DB_SSLMODE' => 'require'],
    'laravel-pg-fixed' => $postgres + ['DB_SSLMODE' => 'verify-full'],
    'laravel-mysql-ca' => ['DB_CONNECTION' => 'mysql', 'MYSQL_ATTR_SSL_CA' => $authority] + $database,
];

function mysqli_login(bool $checked): void
{
    global $host, $password, $port, $authority;
    $db = mysqli_init();
    if ($checked) {
        mysqli_options($db, MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, true);
        mysqli_ssl_set($db, null, null, $authority, null, null);
    }
    mysqli_real_connect($db, $host, 'app', $password, 'db', (int) $port, null, MYSQLI_CLIENT_SSL);
}

function laravel(string $name, array $settings): void
{
    $quiet = ['APP_ENV' => 'production', 'LOG_CHANNEL' => 'stderr', 'CACHE_STORE' => 'array', 'SESSION_DRIVER' => 'array'];
    foreach ($quiet + $settings as $key => $value) {
        putenv("$key=$value");
        $_ENV[$key] = $_SERVER[$key] = $value;
    }
    require '/app/vendor/autoload.php';
    $app = require '/app/bootstrap/app.php';
    $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
    if ($name === 'laravel-mail-fixed') {
        config(['mail.mailers.smtp.require_tls' => true]);
    }
    if (str_starts_with($name, 'laravel-mail')) {
        Illuminate\Support\Facades\Mail::raw('x', fn ($m) => $m->to('b@server.test')->from('a@server.test')->subject('x'));
    } else {
        Illuminate\Support\Facades\DB::select('select 1');
    }
}

try {
    match ($name) {
        // What WordPress does with define('MYSQL_CLIENT_FLAGS', MYSQLI_CLIENT_SSL).
        'wordpress-mysqli-ssl' => mysqli_login(false),
        'mysqli-fixed' => mysqli_login(true),
        default => laravel($name, $settings[$name]),
    };
} catch (Throwable $e) {
    echo substr($e->getMessage(), 0, 260), "\n";
}
