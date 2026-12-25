<?php
session_start();
require 'config.php';

if (checkAuth($pdo)) {
    header('Location: dashboard.php');
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    $remember = isset($_POST['remember']);

    if ($username === '' || $password === '') {
        $error = 'Please enter both username and password.';
    } else {
        $stmt = $pdo->prepare("SELECT id, username, password FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        if ($user && password_verify($password, $user['password'])) {
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];

            // Handle "Stay signed in" (30 days)
            if ($remember) {
                $selector = bin2hex(random_bytes(16));
                $validator = bin2hex(random_bytes(32));
                $hashedValidator = hash('sha256', $validator);
                $expiresAt = date('Y-m-d H:i:s', time() + (86400 * 30));

                $tokenStmt = $pdo->prepare(
                    "INSERT INTO remember_tokens (user_id, selector, hashed_validator, expires_at)
                     VALUES (?, ?, ?, ?)"
                );
                $tokenStmt->execute([$user['id'], $selector, $hashedValidator, $expiresAt]);

                setcookie('remember_me', "$selector:$validator", [
                    'expires' => time() + (86400 * 30),
                    'path' => '/',
                    'httponly' => true,
                    'samesite' => 'Lax',
                ]);
            }

            header('Location: dashboard.php');
            exit;
        } else {
            $error = 'Invalid username or password.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div>
    <form class="login-card" method="POST" action="login.php">
        <div class="card-body">
            <?php if ($error): ?>
                <div class="alert alert-error"><?= htmlspecialchars($error) ?></div>
            <?php endif; ?>

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required autofocus
                       value="<?= htmlspecialchars($_POST['username'] ?? '') ?>">
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
        </div>

        <div class="card-footer">
            <button type="submit" class="btn-login">Login</button>
            <label class="remember-wrapper">
                <input type="checkbox" name="remember" value="1">
                Stay signed in
            </label>
        </div>
    </form>

    <div class="helper-link">
        Don't have an account? <a href="registration.php">Register here</a>
    </div>
</div>

</body>
</html>
