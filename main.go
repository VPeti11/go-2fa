package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

var templates = template.Must(template.ParseGlob("html/*.html"))
var sessionPassword string

type Stored struct {
	Data string `json:"data"`
}

type Entry struct {
	Label  string `json:"label"`
	Secret string `json:"secret"`
}

func deriveKey(password string) []byte {
	hash := sha256.Sum256([]byte(password))
	return hash[:]
}

func encrypt(data, password string) string {
	key := deriveKey(password)

	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)

	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)

	ciphertext := gcm.Seal(nonce, nonce, []byte(data), nil)
	return hex.EncodeToString(ciphertext)
}

func decrypt(enc, password string) string {
	key := deriveKey(password)

	data, err := hex.DecodeString(enc)
	if err != nil {
		return ""
	}

	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)

	nonceSize := gcm.NonceSize()
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]

	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return ""
	}

	return string(plain)
}

func loadEntries() []Entry {
	file, err := os.ReadFile("store.json")
	if err != nil {
		return []Entry{}
	}

	var stored Stored
	json.Unmarshal(file, &stored)

	decrypted := decrypt(stored.Data, sessionPassword)
	if decrypted == "" {
		return []Entry{}
	}

	var entries []Entry
	json.Unmarshal([]byte(decrypted), &entries)
	return entries
}

func saveEntries(entries []Entry) {
	data, _ := json.Marshal(entries)
	enc := encrypt(string(data), sessionPassword)

	out, _ := json.Marshal(Stored{Data: enc})
	os.WriteFile("store.json", out, 0600)
}

func generateCode(secret string) string {
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		return "Invalid"
	}

	return code
}

func isLoggedIn(r *http.Request) bool {
	cookie, err := r.Cookie("session")
	return err == nil && cookie.Value == "ok"
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		sessionPassword = r.FormValue("password")

		http.SetCookie(w, &http.Cookie{
			Name:  "session",
			Value: "ok",
			Path:  "/",
		})

		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	templates.ExecuteTemplate(w, "login.html", nil)
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if !isLoggedIn(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	entries := loadEntries()

	if r.Method == http.MethodPost {
		label := r.FormValue("label")
		secret := r.FormValue("secret")

		if label != "" && secret != "" {
			entries = append(entries, Entry{label, secret})
			saveEntries(entries)
		}

		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	templates.ExecuteTemplate(w, "index.html", nil)
}

func codesHandler(w http.ResponseWriter, r *http.Request) {
	if !isLoggedIn(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	entries := loadEntries()

	type View struct {
		Label string `json:"label"`
		Code  string `json:"code"`
	}

	var result []View
	for _, e := range entries {
		result = append(result, View{
			Label: e.Label,
			Code:  generateCode(e.Secret),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func main() {
	http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	http.HandleFunc("/", indexHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/codes", codesHandler)

	fmt.Println("Running at http://localhost:4587")
	log.Fatal(http.ListenAndServe("127.0.0.1:4587", nil))
}
