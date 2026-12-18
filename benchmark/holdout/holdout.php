<?php
// Held-out cases (PHP), written after the rules were tuned.
class Holdout {
    public function show(Request $request) {
        $id = $request->input('id');
        return DB::select("select * from users where id = $id"); // VULN: sql
    }

    public function showSafe(Request $request) {
        return DB::select('select * from users where id = ?', [$request->input('id')]);
    }

    public function mine(Request $request, $id) {
        return Order::where('id', $id)->where('user_id', auth()->id())->first();
    }

    public function go() {
        header("Location: " . $_GET['url']); // VULN: redirect
    }

    public function upload() {
        move_uploaded_file($_FILES['f']['tmp_name'], 'uploads/' . $_FILES['f']['name']); // VULN: path, upload
    }

    public function hashPw($pw) {
        return password_hash($pw, PASSWORD_DEFAULT);
    }
}
