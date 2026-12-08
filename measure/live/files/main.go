package main

import (
	"fmt"
	"net/http"
)

func main() {
	fmt.Println("listening")
	http.ListenAndServeTLS(":8443", "/c/cert.pem", "/c/key.pem",
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") }))
}
