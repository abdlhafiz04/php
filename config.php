<?php
$host = 'localhost';
$dbname = 'asme12';
$db_user = 'root';
$db_pass = ''; // Default is empty in XAMPP
$port = "3305";

try {
    $pdo = new PDO(
        "mysql:host=$host;port=$port;dbname=$dbname;charset=utf8mb4",
        $db_user,
        $db_pass,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]
    );
} catch (PDOException $e) {
    die("Database connection failed: " . $e->getMessage());
}

// Helper to check if user is logged in via session or "Stay signed in" cookie
function checkAuth(PDO $pdo): bool {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }

    if (isset($_SESSION['user_id'])) {
        return true;
    }

    if (!empty($_COOKIE['remember_me'])) {
        $parts = explode(':', $_COOKIE['remember_me']);
        if (count($parts) === 2) {
            [$selector, $validator] = $parts;

            $stmt = $pdo->prepare(
                "SELECT rt.user_id, rt.hashed_validator, u.username
                 FROM remember_tokens rt
                 JOIN users u ON u.id = rt.user_id
                 WHERE rt.selector = ? AND rt.expires_at > NOW()"
            );
            $stmt->execute([$selector]);
            $token = $stmt->fetch();

            if ($token && hash_equals($token['hashed_validator'], hash('sha256', $validator))) {
                session_regenerate_id(true);
                $_SESSION['user_id'] = $token['user_id'];
                $_SESSION['username'] = $token['username'];
                return true;
            }
        }
    }

    return false;
}
