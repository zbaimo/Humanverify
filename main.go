package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"math/bits"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static/*
var staticFS embed.FS

const (
	baseDifficulty = 14                     // 基础难度(前导0比特数)
	maxExtra       = 8                      // 高频请求时最多追加的难度
	challengeTTL   = 2 * time.Minute        // 题目有效期
	tokenTTL       = 5 * time.Minute        // 通过令牌有效期
	minSolveDelay  = 500 * time.Millisecond // 题目发出后至少多久才能提交
)

type chal struct {
	N  string `json:"n"`  // nonce
	D  int    `json:"d"`  // difficulty
	I  int64  `json:"i"`  // issued at (ms)
	E  int64  `json:"e"`  // expire at (ms)
	IP string `json:"ip"` // bound ip
}

type tok struct {
	ID string `json:"id"`
	E  int64  `json:"e"`
	IP string `json:"ip"`
	T  string `json:"t"`
}

type signals struct {
	WebDriver bool `json:"wd"`
	Events    int  `json:"ev"` // 指针/键盘/触摸事件数
}

type server struct {
	key        []byte
	serverKey  string
	trustProxy bool
	allowOrig  string

	mu   sync.Mutex
	used map[string]int64   // 已使用的 nonce / token id -> 过期时间(ms)
	hits map[string][]int64 // ip -> 最近请求时间(ms)
}

func main() {
	s := &server{
		used:       map[string]int64{},
		hits:       map[string][]int64{},
		trustProxy: os.Getenv("HV_TRUST_PROXY") == "1",
		allowOrig:  getenv("HV_ALLOW_ORIGIN", "*"),
	}

	if k := os.Getenv("HV_SECRET"); k != "" {
		s.key = []byte(k)
	} else {
		s.key = randBytes(32)
		log.Println("[warn] 未设置 HV_SECRET，使用随机密钥，重启后已签发的令牌将失效")
	}
	s.serverKey = os.Getenv("HV_SERVER_KEY")
	if s.serverKey == "" {
		s.serverKey = hex.EncodeToString(randBytes(16))
		log.Printf("[warn] 未设置 HV_SERVER_KEY，临时生成: %s", s.serverKey)
	}

	sub, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/challenge", s.cors(s.handleChallenge))
	mux.HandleFunc("/api/verify", s.cors(s.handleVerify))
	mux.HandleFunc("/api/siteverify", s.handleSiteVerify)
	mux.HandleFunc("/demo/submit", s.handleDemoSubmit)
	mux.HandleFunc("/widget.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=300")
		http.ServeFileFS(w, r, sub, "widget.js")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/demo" {
			http.NotFound(w, r)
			return
		}
		http.ServeFileFS(w, r, sub, "demo.html")
	})

	go s.janitor()

	addr := getenv("HV_ADDR", ":8080")
	log.Printf("listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// ---------- handlers ----------

func (s *server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now()
	d := s.difficulty(ip, now)
	c := chal{
		N:  hex.EncodeToString(randBytes(16)),
		D:  d,
		I:  now.UnixMilli(),
		E:  now.Add(challengeTTL).UnixMilli(),
		IP: ip,
	}
	writeJSON(w, 200, map[string]any{
		"challenge":  s.sign(c),
		"nonce":      c.N,
		"difficulty": c.D,
	})
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "error": "method"})
		return
	}
	var req struct {
		Challenge string  `json:"challenge"`
		Counter   uint64  `json:"counter"`
		Signals   signals `json:"signals"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "error": "bad-request"})
		return
	}
	var c chal
	if err := s.open(req.Challenge, &c); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "error": "bad-challenge"})
		return
	}
	now := time.Now()
	ip := s.clientIP(r)
	switch {
	case now.UnixMilli() > c.E:
		writeJSON(w, 400, map[string]any{"success": false, "error": "expired"})
		return
	case c.IP != ip:
		writeJSON(w, 400, map[string]any{"success": false, "error": "ip-mismatch"})
		return
	case now.UnixMilli()-c.I < minSolveDelay.Milliseconds():
		writeJSON(w, 400, map[string]any{"success": false, "error": "too-fast"})
		return
	}
	if !s.markUsed("c:"+c.N, c.E) {
		writeJSON(w, 400, map[string]any{"success": false, "error": "replayed"})
		return
	}
	if !checkPoW(c.N, req.Counter, c.D) {
		writeJSON(w, 400, map[string]any{"success": false, "error": "bad-pow"})
		return
	}
	if req.Signals.WebDriver || req.Signals.Events <= 0 {
		writeJSON(w, 403, map[string]any{"success": false, "error": "suspicious"})
		return
	}

	exp := now.Add(tokenTTL)
	t := tok{ID: hex.EncodeToString(randBytes(12)), E: exp.UnixMilli(), IP: ip, T: "tok"}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"token":   s.sign(t),
		"expires": exp.UnixMilli(),
	})
}

// 业务后端调用: POST secret=...&token=...[&remoteip=...]  (表单或 JSON)
func (s *server) handleSiteVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "error-codes": []string{"method"}})
		return
	}
	var secret, token, remoteIP string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var b struct {
			Secret   string `json:"secret"`
			Token    string `json:"token"`
			RemoteIP string `json:"remoteip"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b)
		secret, token, remoteIP = b.Secret, b.Token, b.RemoteIP
	} else {
		_ = r.ParseForm()
		secret, token, remoteIP = r.FormValue("secret"), r.FormValue("token"), r.FormValue("remoteip")
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(s.serverKey)) != 1 {
		writeJSON(w, 401, map[string]any{"success": false, "error-codes": []string{"invalid-secret"}})
		return
	}
	ok, code := s.checkToken(token, remoteIP)
	if !ok {
		writeJSON(w, 200, map[string]any{"success": false, "error-codes": []string{code}})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true})
}

// 演示用: 表单提交 -> 本进程内直接校验
func (s *server) handleDemoSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ok, code := s.checkToken(r.FormValue("hv-token"), s.clientIP(r))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !ok {
		w.WriteHeader(403)
		_, _ = w.Write([]byte("验证失败: " + code))
		return
	}
	_, _ = w.Write([]byte("验证通过，表单已提交: " + r.FormValue("name")))
}

// ---------- core ----------

func (s *server) checkToken(token, remoteIP string) (bool, string) {
	var t tok
	if err := s.open(token, &t); err != nil || t.T != "tok" {
		return false, "invalid-token"
	}
	if time.Now().UnixMilli() > t.E {
		return false, "expired-token"
	}
	if remoteIP != "" && remoteIP != t.IP {
		return false, "ip-mismatch"
	}
	if !s.markUsed("t:"+t.ID, t.E) {
		return false, "token-already-used"
	}
	return true, ""
}

func (s *server) difficulty(ip string, now time.Time) int {
	cut := now.Add(-time.Minute).UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hits[ip][:0]
	for _, t := range s.hits[ip] {
		if t > cut {
			h = append(h, t)
		}
	}
	h = append(h, now.UnixMilli())
	s.hits[ip] = h
	extra := (len(h) / 4) * 2
	if extra > maxExtra {
		extra = maxExtra
	}
	return baseDifficulty + extra
}

func checkPoW(nonce string, counter uint64, diff int) bool {
	sum := sha256.Sum256([]byte(nonce + ":" + strconv.FormatUint(counter, 10)))
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(b)
		break
	}
	return n >= diff
}

func (s *server) markUsed(id string, expMs int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.used[id]; ok {
		return false
	}
	s.used[id] = expMs
	return true
}

func (s *server) janitor() {
	for range time.Tick(time.Minute) {
		now := time.Now().UnixMilli()
		cut := now - 60_000
		s.mu.Lock()
		for k, e := range s.used {
			if e < now {
				delete(s.used, k)
			}
		}
		for ip, h := range s.hits {
			if len(h) == 0 || h[len(h)-1] < cut {
				delete(s.hits, ip)
			}
		}
		s.mu.Unlock()
	}
}

// ---------- sign / helpers ----------

func (s *server) mac(body string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *server) sign(v any) string {
	b, _ := json.Marshal(v)
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + s.mac(body)
}

func (s *server) open(tokenStr string, out any) error {
	i := strings.LastIndexByte(tokenStr, '.')
	if i <= 0 {
		return errors.New("format")
	}
	body, sig := tokenStr[:i], tokenStr[i+1:]
	if !hmac.Equal([]byte(sig), []byte(s.mac(body))) {
		return errors.New("signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (s *server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			return strings.TrimSpace(strings.Split(v, ",")[0])
		}
		if v := r.Header.Get("X-Real-IP"); v != "" {
			return strings.TrimSpace(v)
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *server) cors(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", s.allowOrig)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
