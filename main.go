package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dataFile       = "data/startpage.json"
	envFile        = ".env"
	publicDir      = "public"
	staticPageFile = "public/index.html"
	defaultAddr    = ":8080"
)

var (
	errUnauthorized = errors.New("unauthorized")
)

type App struct {
	mu       sync.Mutex
	store    Store
	sessions map[string]time.Time
}

type Store struct {
	Version      int        `json:"version"`
	Title        string     `json:"title"`
	PasswordHash string     `json:"password_hash"`
	Categories   []Category `json:"categories"`
}

type Category struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Links []Link `json:"links"`
}

type Link struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

type SettingsView struct {
	Store Store
	Flash string
	Error string
}

func main() {
	if err := loadEnvFile(envFile); err != nil {
		log.Fatal(err)
	}

	app := &App{sessions: make(map[string]time.Time)}
	if err := app.load(); err != nil {
		log.Fatal(err)
	}
	if err := app.renderStaticPage(); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", app.handleIndex)
	mux.HandleFunc("/settings", app.handleSettings)
	mux.HandleFunc("/login", app.handleLogin)
	mux.HandleFunc("/logout", app.handleLogout)
	mux.HandleFunc("/settings/category/add", app.requireAuth(app.handleAddCategory))
	mux.HandleFunc("/settings/category/remove", app.requireAuth(app.handleRemoveCategory))
	mux.HandleFunc("/settings/link/add", app.requireAuth(app.handleAddLink))
	mux.HandleFunc("/settings/link/remove", app.requireAuth(app.handleRemoveLink))
	mux.HandleFunc("/settings/password", app.requireAuth(app.handlePassword))

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	log.Printf("startpage listening on http://localhost%s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return errors.New("invalid .env line: " + line)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			return errors.New("invalid .env line with empty key")
		}
		value = strings.Trim(value, `"'`)
		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, value); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func (a *App) load() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(dataFile), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(publicDir, 0755); err != nil {
		return err
	}

	b, err := os.ReadFile(dataFile)
	if errors.Is(err, os.ErrNotExist) {
		password := os.Getenv("STARTPAGE_PASSWORD")
		if password == "" {
			password = "changeme"
			log.Println("using default settings password: changeme")
		}
		a.store = Store{
			Version:      1,
			Title:        "Startpage",
			PasswordHash: hashPassword(password),
			Categories: []Category{
				{
					ID:   newID(),
					Name: "Search",
					Links: []Link{
						{ID: newID(), Title: "Google", URL: "https://www.google.com"},
						{ID: newID(), Title: "DuckDuckGo", URL: "https://duckduckgo.com"},
					},
				},
				{
					ID:   newID(),
					Name: "Code",
					Links: []Link{
						{ID: newID(), Title: "GitHub", URL: "https://github.com"},
					},
				},
			},
		}
		return a.saveLocked()
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &a.store); err != nil {
		return err
	}
	if a.store.Version == 0 {
		a.store.Version = 1
	}
	if a.store.Title == "" {
		a.store.Title = "Startpage"
	}
	return nil
}

func (a *App) saveAndRender() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.saveLocked(); err != nil {
		return err
	}
	return renderStaticPage(a.store)
}

func (a *App) saveLocked() error {
	b, err := json.MarshalIndent(a.store, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dataFile, b, 0600)
}

func (a *App) renderStaticPage() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return renderStaticPage(a.store)
}

func renderStaticPage(store Store) error {
	if err := os.MkdirAll(publicDir, 0755); err != nil {
		return err
	}
	f, err := os.Create(staticPageFile)
	if err != nil {
		return err
	}
	defer f.Close()
	return indexTemplate.Execute(f, store)
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, staticPageFile)
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.isAuthenticated(r) {
		a.renderLogin(w, "")
		return
	}
	a.renderSettings(w, SettingsView{
		Store: cloneStore(a.currentStore()),
		Flash: r.URL.Query().Get("flash"),
	})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.checkPassword(r.FormValue("password")) {
		a.renderLogin(w, "invalid password")
		return
	}
	token := newToken()
	a.mu.Lock()
	a.sessions[token] = time.Now().Add(24 * time.Hour)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "startpage_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("startpage_session")
	if err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "startpage_session", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) handleAddCategory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		a.settingsError(w, "category name is required")
		return
	}
	a.mu.Lock()
	a.store.Categories = append(a.store.Categories, Category{ID: newID(), Name: name})
	sort.SliceStable(a.store.Categories, func(i, j int) bool {
		return strings.ToLower(a.store.Categories[i].Name) < strings.ToLower(a.store.Categories[j].Name)
	})
	a.mu.Unlock()
	a.persistOrError(w, r, "category added")
}

func (a *App) handleRemoveCategory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.FormValue("id")
	a.mu.Lock()
	categories := a.store.Categories[:0]
	for _, category := range a.store.Categories {
		if category.ID != id {
			categories = append(categories, category)
		}
	}
	a.store.Categories = categories
	a.mu.Unlock()
	a.persistOrError(w, r, "category removed")
}

func (a *App) handleAddLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	categoryID := r.FormValue("category_id")
	title := strings.TrimSpace(r.FormValue("title"))
	linkURL := strings.TrimSpace(r.FormValue("url"))
	if title == "" || linkURL == "" || categoryID == "" {
		a.settingsError(w, "category, title, and url are required")
		return
	}
	parsed, err := url.ParseRequestURI(linkURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		a.settingsError(w, "url must include http:// or https://")
		return
	}

	a.mu.Lock()
	found := false
	for i := range a.store.Categories {
		if a.store.Categories[i].ID == categoryID {
			a.store.Categories[i].Links = append(a.store.Categories[i].Links, Link{ID: newID(), Title: title, URL: linkURL})
			sort.SliceStable(a.store.Categories[i].Links, func(j, k int) bool {
				return strings.ToLower(a.store.Categories[i].Links[j].Title) < strings.ToLower(a.store.Categories[i].Links[k].Title)
			})
			found = true
			break
		}
	}
	a.mu.Unlock()
	if !found {
		a.settingsError(w, "category not found")
		return
	}
	a.persistOrError(w, r, "link added")
}

func (a *App) handleRemoveLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	categoryID := r.FormValue("category_id")
	linkID := r.FormValue("link_id")
	a.mu.Lock()
	for i := range a.store.Categories {
		if a.store.Categories[i].ID == categoryID {
			links := a.store.Categories[i].Links[:0]
			for _, link := range a.store.Categories[i].Links {
				if link.ID != linkID {
					links = append(links, link)
				}
			}
			a.store.Categories[i].Links = links
			break
		}
	}
	a.mu.Unlock()
	a.persistOrError(w, r, "link removed")
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	password := r.FormValue("password")
	confirm := r.FormValue("confirm")
	if len(password) < 8 {
		a.settingsError(w, "password must be at least 8 characters")
		return
	}
	if password != confirm {
		a.settingsError(w, "password confirmation does not match")
		return
	}
	a.mu.Lock()
	a.store.PasswordHash = hashPassword(password)
	a.sessions = make(map[string]time.Time)
	a.mu.Unlock()
	a.persistOrError(w, r, "password changed")
}

func (a *App) persistOrError(w http.ResponseWriter, r *http.Request, flash string) {
	if err := a.saveAndRender(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

func (a *App) settingsError(w http.ResponseWriter, msg string) {
	a.renderSettings(w, SettingsView{
		Store: cloneStore(a.currentStore()),
		Error: msg,
	})
}

func (a *App) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.isAuthenticated(r) {
			http.Error(w, errUnauthorized.Error(), http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (a *App) isAuthenticated(r *http.Request) bool {
	c, err := r.Cookie("startpage_session")
	if err != nil || c.Value == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, ok := a.sessions[c.Value]
	if !ok || time.Now().After(expires) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

func (a *App) checkPassword(password string) bool {
	sum := hashPassword(password)
	a.mu.Lock()
	defer a.mu.Unlock()
	return subtle.ConstantTimeCompare([]byte(sum), []byte(a.store.PasswordHash)) == 1
}

func (a *App) currentStore() Store {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cloneStore(a.store)
}

func (a *App) renderLogin(w http.ResponseWriter, errorMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := loginTemplate.Execute(w, struct{ Error string }{Error: errorMsg}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (a *App) renderSettings(w http.ResponseWriter, view SettingsView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := settingsTemplate.Execute(w, view); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func hashPassword(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

func newID() string {
	return strings.ToLower(newToken()[:12])
}

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func cloneStore(store Store) Store {
	copied := Store{
		Version:      store.Version,
		Title:        store.Title,
		PasswordHash: store.PasswordHash,
		Categories:   make([]Category, len(store.Categories)),
	}
	for i, category := range store.Categories {
		copied.Categories[i] = Category{
			ID:    category.ID,
			Name:  category.Name,
			Links: append([]Link(nil), category.Links...),
		}
	}
	return copied
}

var (
	indexTemplate    = template.Must(template.ParseFiles("templates/index.html"))
	loginTemplate    = template.Must(template.ParseFiles("templates/login.html"))
	settingsTemplate = template.Must(template.ParseFiles("templates/settings.html"))
)
