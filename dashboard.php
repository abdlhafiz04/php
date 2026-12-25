<?php
session_start();
require 'config.php';

if (!checkAuth($pdo)) {
    header('Location: login.php');
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div class="login-card">
    <div class="card-body">
        <h2 style="color: #2f5e7a; margin-bottom: 10px;">
            Welcome, <?= htmlspecialchars($_SESSION['username']) ?>!
        </h2>
        <p style="color: #555; font-size: 14px;">
            You are successfully signed in.
        </p>
    </div>
    <div class="card-footer">
        <a href="logout.php" class="btn-login" style="text-decoration: none; display: inline-block;">
            Logout
        </a>
    </div>
</div>

</body>
</html>
