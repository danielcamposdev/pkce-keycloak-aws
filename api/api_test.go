package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type mapa = map[string]any

func codificar(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func assinar(t *testing.T, chave *rsa.PrivateKey, cabecalho, conteudo mapa) string {
	t.Helper()
	base := codificar(cabecalho) + "." + codificar(conteudo)
	resumo := sha256.Sum256([]byte(base))
	s, err := rsa.SignPKCS1v15(rand.Reader, chave, crypto.SHA256, resumo[:])
	if err != nil {
		t.Fatal(err)
	}
	return base + "." + base64.RawURLEncoding.EncodeToString(s)
}

func TestRotas(t *testing.T) {
	chave, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	outra, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(mapa{"keys": []mapa{{
			"kid": "k1", "kty": "RSA", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(chave.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(chave.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()

	api := rotas(&Validador{Issuer: "http://kc/realms/r", Audience: "api-estudo", JWKSURL: jwks.URL})

	rs256 := mapa{"alg": "RS256", "kid": "k1"}
	// com devolve as claims de um leitor válido, com as alterações pedidas.
	com := func(alteracoes mapa) mapa {
		c := mapa{
			"iss": "http://kc/realms/r", "aud": []string{"api-estudo", "account"}, "typ": "Bearer",
			"exp": time.Now().Add(time.Minute).Unix(), "preferred_username": "aluno",
			"realm_access": mapa{"roles": []string{"leitor"}},
		}
		for k, v := range alteracoes {
			c[k] = v
		}
		return c
	}
	valido := assinar(t, chave, rs256, com(nil))

	casos := []struct {
		nome, rota, token string
		status            int
	}{
		{"rota pública sem token", "/api/publico", "", 200},
		{"sem token", "/api/leitor", "", 401},
		{"leitor na rota de leitor", "/api/leitor", valido, 200},
		{"leitor na rota de editor", "/api/editor", valido, 403},
		{"editor na rota de editor", "/api/editor", assinar(t, chave, rs256, com(mapa{"realm_access": mapa{"roles": []string{"editor"}}})), 200},
		{"aud em texto", "/api/leitor", assinar(t, chave, rs256, com(mapa{"aud": "api-estudo"})), 200},
		{"assinado por outra chave", "/api/leitor", assinar(t, outra, rs256, com(nil)), 401},
		{"conteúdo trocado", "/api/leitor", codificar(rs256) + "." + codificar(com(mapa{"preferred_username": "x"})) + valido[len(valido)-343:], 401},
		{"alg none", "/api/leitor", codificar(mapa{"alg": "none"}) + "." + codificar(com(nil)) + ".", 401},
		{"alg HS256", "/api/leitor", assinar(t, chave, mapa{"alg": "HS256", "kid": "k1"}, com(nil)), 401},
		{"kid desconhecido", "/api/leitor", assinar(t, chave, mapa{"alg": "RS256", "kid": "k2"}, com(nil)), 401},
		{"outro emissor", "/api/leitor", assinar(t, chave, rs256, com(mapa{"iss": "http://outro"})), 401},
		{"outra audiência", "/api/leitor", assinar(t, chave, rs256, com(mapa{"aud": "outra-api"})), 401},
		{"id_token no lugar do access token", "/api/leitor", assinar(t, chave, rs256, com(mapa{"typ": "ID"})), 401},
		{"expirado", "/api/leitor", assinar(t, chave, rs256, com(mapa{"exp": time.Now().Add(-time.Minute).Unix()})), 401},
		{"sem exp", "/api/leitor", assinar(t, chave, rs256, com(mapa{"exp": 0})), 401},
		{"ainda não válido", "/api/leitor", assinar(t, chave, rs256, com(mapa{"nbf": time.Now().Add(time.Hour).Unix()})), 401},
		{"lixo", "/api/leitor", "abc", 401},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, c.rota, nil)
			if c.token != "" {
				req.Header.Set("Authorization", "Bearer "+c.token)
			}
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != c.status {
				t.Fatalf("status %d, esperado %d: %s", w.Code, c.status, w.Body)
			}
		})
	}
}
