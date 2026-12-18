package main

import (
    "net/http"
    "strconv"
)

var balance = 1000

func withdraw(w http.ResponseWriter, r *http.Request) {

    amount, _ := strconv.Atoi(r.URL.Query().Get("amount"))

    if balance >= amount {
        balance -= amount  // VULN: amount, race
        w.Write([]byte("Withdrawal successful"))
    } else {
        w.Write([]byte("Insufficient funds"))
    }
}

func main() {
    http.HandleFunc("/withdraw", withdraw)
    http.ListenAndServe(":8080", nil)
}
