package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type JWTClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

type JWTManager struct {
	secret string
}

func NewJWTManager(secret string) *JWTManager {
	return &JWTManager{secret: secret}
}

func (j *JWTManager) GenerateToken(username string) (string, error) {
	now := time.Now()
	claims := JWTClaims{
		Sub: username,
		Iat: now.Unix(),
		Exp: now.Add(24 * time.Hour).Unix(),
	}

	header := map[string]string{"alg": "HS256", "typ": "JWT"}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := headerB64 + "." + claimsB64
	signature := j.sign(signingInput)

	return signingInput + "." + signature, nil
}

func (j *JWTManager) sign(data string) string {
	h := sha256.New()
	h.Write([]byte(data + j.secret))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (j *JWTManager) ValidateToken(token string) (*JWTClaims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}

	signingInput := parts[0] + "." + parts[1]
	expectedSig := j.sign(signingInput)

	if expectedSig != parts[2] {
		return nil, false
	}

	claimsData, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}

	var claims JWTClaims
	if err := json.Unmarshal(claimsData, &claims); err != nil {
		return nil, false
	}

	if claims.Exp < time.Now().Unix() {
		return nil, false
	}

	return &claims, true
}

func (j *JWTManager) AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			cookie, err := r.Cookie("jwt_token")
			if err == nil {
				authHeader = "Bearer " + cookie.Value
			}
		}

		if authHeader == "" {
			writeError(w, http.StatusUnauthorized, "missing authorization")
			return
		}

		tokenStr := authHeader
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenStr = strings.TrimPrefix(authHeader, "Bearer ")
		}

		claims, valid := j.ValidateToken(tokenStr)
		if !valid {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}

		r.Header.Set("X-User", claims.Sub)
		next(w, r)
	}
}

func (j *JWTManager) LoginHandler(cfg *Config, store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		if req.Username != cfg.AdminUser || req.Password != cfg.AdminPass {
			store.AddAuditLog(&AuditLog{
				ID:       generateUUID(),
				Timestamp: time.Now(),
				User:     req.Username,
				Action:   "login_failed",
				Resource: "auth",
				ClientIP: getClientIP(r),
			})
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}

		token, err := j.GenerateToken(req.Username)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "token generation failed")
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "jwt_token",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   86400,
		})

		store.AddAuditLog(&AuditLog{
			ID:       generateUUID(),
			Timestamp: time.Now(),
			User:     req.Username,
			Action:   "login",
			Resource: "auth",
			ClientIP: getClientIP(r),
		})

		writeJSON(w, http.StatusOK, map[string]string{
			"token":    token,
			"username": req.Username,
		})
	}
}
