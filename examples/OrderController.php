<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function refund(Request $request, $id)
    {
        $order = Order::find($id);
        if ($order->status != 'delivered') {
            abort(400, 'Not eligible');
        }
        $amount = $request->input('amount') ?? $order->total;
        Wallet::credit($request->user()->id, $amount);
        $order->status = 'refunded';
        $order->save();
        return response()->json(['ok' => true]);
    }

    public function search(Request $request)
    {
        $name = $_GET['name'];
        $result = mysqli_query($this->conn, "SELECT * FROM users WHERE name = '" . $name . "'");
        echo "<h2>Results for " . $name . "</h2>";
        $page = $_GET['page'];
        include($page . '.php');
    }
}
