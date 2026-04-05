package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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

	"github.com/gorilla/securecookie"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"
)

var hashKey = securecookie.GenerateRandomKey(64)
var blockKey = securecookie.GenerateRandomKey(32)
var s = securecookie.New(hashKey, blockKey)

var templates = template.Must(template.ParseGlob("html/*.html"))

type Stored struct {
	Data string `json:"data"`
	Salt string `json:"salt"`
}

type Entry struct {
	Label  string `json:"label"`
	Secret string `json:"secret"`
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
}

func encrypt(data, password string, salt []byte) (string, error) {
	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil { return "", err }
	gcm, err := cipher.NewGCM(block)
	if err != nil { return "", err }
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil { return "", err }
	ciphertext := gcm.Seal(nonce, nonce, []byte(data), nil)
	return hex.EncodeToString(ciphertext), nil
}

func decrypt(enc, password string, salt []byte) string {
	if password == "" { return "" }
	key := deriveKey(password, salt)
	data, err := hex.DecodeString(enc)
	if err != nil { return "" }
	block, err := aes.NewCipher(key)
	if err != nil { return "" }
	gcm, err := cipher.NewGCM(block)
	if err != nil { return "" }
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize { return "" }
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil { return "" }
	return string(plain)
}

func loadEntries(password string) ([]Entry, error) {
	file, err := os.ReadFile("store.json")
	if err != nil { return []Entry{}, nil }
	var stored Stored
	if err := json.Unmarshal(file, &stored); err != nil { return nil, err }

	salt, _ := hex.DecodeString(stored.Salt)
	decrypted := decrypt(stored.Data, password, salt)

	if decrypted == "" && stored.Data != "" {
		return nil, fmt.Errorf("decryption failed")
	}
	var entries []Entry
	if decrypted != "" {
		json.Unmarshal([]byte(decrypted), &entries)
	}
	return entries, nil
}

func saveEntries(entries []Entry, password string) {
	if password == "" { return }

	salt := make([]byte, 16)
	rand.Read(salt)

	data, _ := json.Marshal(entries)
	enc, err := encrypt(string(data), password, salt)
	if err != nil { return }

	out, _ := json.Marshal(Stored{
		Data: enc,
		Salt: hex.EncodeToString(salt),
	})

	tmpFile := "store.json.tmp"
	if err := os.WriteFile(tmpFile, out, 0600); err != nil { return }
	os.Rename(tmpFile, "store.json")
}

func getPassword(r *http.Request) string {
	if cookie, err := r.Cookie("session"); err == nil {
		var value string
		if err = s.Decode("session", cookie.Value, &value); err == nil {
			return value
		}
	}
	return ""
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		password := r.FormValue("password")
		if encoded, err := s.Encode("session", password); err == nil {
			http.SetCookie(w, &http.Cookie{
				Name: "session", Value: encoded, Path: "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	templates.ExecuteTemplate(w, "login.html", nil)
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	pwd := getPassword(r)
	if pwd == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	entries, err := loadEntries(pwd)
	if err != nil {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login?error=wrong_pass", http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodPost {
		label := r.FormValue("label")
		secret := r.FormValue("secret")
		if label != "" && secret != "" {
			entries = append(entries, Entry{label, secret})
			saveEntries(entries, pwd)
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	templates.ExecuteTemplate(w, "index.html", nil)
}

func codesHandler(w http.ResponseWriter, r *http.Request) {
	pwd := getPassword(r)
	if pwd == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	entries, err := loadEntries(pwd)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	var result []struct {
		Label string `json:"label"`
		Code  string `json:"code"`
	}
	for _, e := range entries {
		result = append(result, struct {
			Label string `json:"label"`
			Code  string `json:"code"`
		}{e.Label, generateCode(e.Secret)})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func generateCode(secret string) string {
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil { return "Invalid" }
	return code
}

func main() {
	http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
	http.HandleFunc("/", indexHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/codes", codesHandler)
	fmt.Println("Running at http://localhost:4587")
	log.Fatal(http.ListenAndServe("127.0.0.1:4587", nil))
}
