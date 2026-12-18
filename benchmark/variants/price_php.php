<?php
class CartController {
    public function checkout(Request $request) {
        $total = $request->input('price') * $request->input('qty');  // VULN: price
        Order::create(['user_id' => auth()->id(), 'total' => $total]);
    }
}
