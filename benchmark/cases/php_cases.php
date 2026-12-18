<?php
// Benchmark corpus (PHP). A line ending in a VULN marker comment must be reported with that rule on that line.

function sqlConcat($conn) {
    $name = $_GET['name'];
    return mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $name . "'"); // VULN: sql
}

function sqlPrepared($pdo) {
    $stmt = $pdo->prepare("SELECT * FROM users WHERE name = :n");
    $stmt->execute(['n' => $_GET['name']]);
    return $stmt->fetchAll();
}

function sqlInt($conn) {
    $id = intval($_GET['id']);
    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
}

function cmd() {
    $host = $_GET['host'];
    return shell_exec("ping -c 1 " . $host); // VULN: cmd
}

function cmdEscaped() {
    return shell_exec("ping -c 1 " . escapeshellarg($_GET['host']));
}

function xssEcho() {
    $name = $_GET['name'];
    echo "<h1>Hello " . $name . "</h1>"; // VULN: xss
}

function xssSafe() {
    echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</h1>";
}

function lfi() {
    $page = $_GET['page'];
    include($page . '.php'); // VULN: path
}

function deser() {
    return unserialize($_COOKIE['data']); // VULN: pickle
}

function evalIt() {
    return eval($_POST['code']); // VULN: eval
}

function weakHash($pw) {
    return md5($pw); // VULN: hash
}

function curlOff($ch) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // VULN: tls
}

$db_password = "root-pa55word"; // VULN: secret

class OrderController {
    public function refund(Request $request, $id) {
        $order = Order::find($id); // VULN: bola
        if ($order->status != 'delivered') abort(400);
        $amount = $request->input('amount') ?? $order->total;
        Wallet::credit($request->user()->id, $amount); // VULN: amount, race
        $order->status = 'refunded';
        $order->save();
    }

    public function refundSafe(Request $request, $id) {
        $order = Order::where('id', $id)->where('user_id', $request->user()->id)->firstOrFail();
        $amount = $request->input('amount');
        if ($amount <= 0 || $amount > $order->total) abort(400);
        $n = Order::where('id', $id)->where('status', 'delivered')->update(['status' => 'refunded']);
        if ($n !== 1) abort(409);
        Wallet::credit($request->user()->id, $amount);
    }
}
