package main

import (
	"net/http"
	"strconv"
	"sync"
)

var (
	mu      sync.Mutex
	balance = 1000
)

func withdraw(w http.ResponseWriter, r *http.Request) {
	amount, err := strconv.Atoi(r.URL.Query().Get("amount"))
	if err != nil || amount <= 0 {
		http.Error(w, "bad amount", 400)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if balance >= amount {
		balance -= amount
	}
}
