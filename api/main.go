// API de estudo protegida pelos access tokens do Keycloak.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	v := &Validador{
		Issuer:   obrigatoria("ISSUER"),
		Audience: obrigatoria("AUDIENCE"),
		JWKSURL:  obrigatoria("JWKS_URL"),
	}
	servidor := &http.Server{
		Addr:              ":8080",
		Handler:           rotas(v),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Print("API ouvindo em ", servidor.Addr)
	log.Fatal(servidor.ListenAndServe())
}

func rotas(v *Validador) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/publico", func(w http.ResponseWriter, r *http.Request) {
		responder(w, http.StatusOK, map[string]any{"mensagem": "Rota aberta: não precisa de token."})
	})
	mux.Handle("GET /api/leitor", exigirRole(v, "leitor", "Você pode ler."))
	mux.Handle("GET /api/editor", exigirRole(v, "editor", "Você pode editar."))
	return mux
}

// exigirRole separa as duas perguntas da API:
// 401 = não sei quem é você; 403 = sei quem é, mas você não pode.
func exigirRole(v *Validador, role, mensagem string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		esquema, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(esquema, "Bearer") {
			w.Header().Set("WWW-Authenticate", "Bearer")
			responder(w, http.StatusUnauthorized, map[string]any{"erro": "envie um access token"})
			return
		}

		claims, err := v.Validar(r.Context(), token)
		if errors.Is(err, errChavesIndisponiveis) {
			log.Print(err)
			responder(w, http.StatusServiceUnavailable, map[string]any{"erro": errChavesIndisponiveis.Error()})
			return
		}
		if err != nil {
			// O motivo detalhado ajuda no estudo; em produção, deixe só no log.
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			responder(w, http.StatusUnauthorized, map[string]any{"erro": err.Error()})
			return
		}

		if !claims.TemRole(role) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			responder(w, http.StatusForbidden, map[string]any{
				"erro":    "falta a role " + role,
				"usuario": claims.Username,
				"roles":   claims.RealmAccess.Roles,
			})
			return
		}
		responder(w, http.StatusOK, map[string]any{
			"mensagem": mensagem,
			"usuario":  claims.Username,
			"roles":    claims.RealmAccess.Roles,
		})
	})
}

func responder(w http.ResponseWriter, status int, corpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(corpo)
}

func obrigatoria(nome string) string {
	valor := os.Getenv(nome)
	if valor == "" {
		log.Fatalf("defina a variável %s", nome)
	}
	return valor
}
