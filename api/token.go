package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Validação de access token escrita com a biblioteca padrão para mostrar cada
// etapa. Em um projeto real, use uma biblioteca mantida, como coreos/go-oidc.

const (
	tolerancia      = 30 * time.Second // diferença aceita entre relógios
	intervaloChaves = 10 * time.Second // evita buscar chaves a cada kid inventado
)

// Claims são os campos do token usados pela API.
type Claims struct {
	Issuer      string    `json:"iss"`
	Audience    audiencia `json:"aud"`
	ExpiresAt   int64     `json:"exp"`
	NotBefore   int64     `json:"nbf"`
	Type        string    `json:"typ"`
	Username    string    `json:"preferred_username"`
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

func (c *Claims) TemRole(role string) bool {
	return slices.Contains(c.RealmAccess.Roles, role)
}

// audiencia aceita os dois formatos permitidos no JWT: texto ou lista.
type audiencia []string

func (a *audiencia) UnmarshalJSON(b []byte) error {
	var um string
	if json.Unmarshal(b, &um) == nil {
		*a = audiencia{um}
		return nil
	}
	var varios []string
	if err := json.Unmarshal(b, &varios); err != nil {
		return err
	}
	*a = varios
	return nil
}

// Validador confere tokens emitidos por um realm do Keycloak.
type Validador struct {
	Issuer   string // endereço público, o mesmo que aparece em "iss"
	Audience string // quem deve aceitar o token: esta API
	JWKSURL  string // endereço interno das chaves públicas

	mu          sync.Mutex
	chaves      map[string]*rsa.PublicKey
	ultimaBusca time.Time
}

func (v *Validador) Validar(ctx context.Context, token string) (*Claims, error) {
	partes := strings.Split(token, ".")
	if len(partes) != 3 {
		return nil, errors.New("o token não tem três partes")
	}

	// 1. Algoritmo fixo: aceitar o que o token pede permitiria "none" ou HS256.
	var cabecalho struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodificar(partes[0], &cabecalho); err != nil {
		return nil, fmt.Errorf("cabeçalho inválido: %w", err)
	}
	if cabecalho.Alg != "RS256" {
		return nil, fmt.Errorf("algoritmo %q não aceito", cabecalho.Alg)
	}

	// 2. Assinatura: prova que o Keycloak emitiu e que ninguém alterou o token.
	chave, err := v.chave(ctx, cabecalho.Kid)
	if err != nil {
		return nil, err
	}
	assinatura, err := base64.RawURLEncoding.DecodeString(partes[2])
	if err != nil {
		return nil, errors.New("assinatura mal formada")
	}
	resumo := sha256.Sum256([]byte(partes[0] + "." + partes[1]))
	if err := rsa.VerifyPKCS1v15(chave, crypto.SHA256, resumo[:], assinatura); err != nil {
		return nil, errors.New("assinatura inválida")
	}

	// 3. Conteúdo: só é confiável depois de conferir a assinatura.
	var c Claims
	if err := decodificar(partes[1], &c); err != nil {
		return nil, fmt.Errorf("conteúdo inválido: %w", err)
	}
	agora := time.Now()
	switch {
	case c.Issuer != v.Issuer:
		return nil, errors.New("emissor (iss) inesperado")
	case !slices.Contains(c.Audience, v.Audience):
		return nil, errors.New("token não destinado a esta API (aud)")
	case c.Type != "Bearer":
		return nil, errors.New("não é um access token (typ)")
	case agora.After(time.Unix(c.ExpiresAt, 0).Add(tolerancia)):
		return nil, errors.New("token expirado (exp)")
	case agora.Add(tolerancia).Before(time.Unix(c.NotBefore, 0)):
		return nil, errors.New("token ainda não é válido (nbf)")
	}
	return &c, nil
}

// chave devolve a chave pública do kid. Um kid desconhecido provoca nova busca,
// porque o Keycloak pode ter trocado as chaves.
func (v *Validador) chave(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if k, ok := v.chaves[kid]; ok {
		return k, nil
	}
	if time.Since(v.ultimaBusca) >= intervaloChaves {
		chaves, err := buscarChaves(ctx, v.JWKSURL)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errChavesIndisponiveis, err)
		}
		v.chaves, v.ultimaBusca = chaves, time.Now()
	}
	if k, ok := v.chaves[kid]; ok {
		return k, nil
	}
	return nil, errors.New("chave de assinatura desconhecida (kid)")
}

var errChavesIndisponiveis = errors.New("chaves do Keycloak indisponíveis")

var clienteHTTP = &http.Client{Timeout: 5 * time.Second}

func buscarChaves(ctx context.Context, url string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := clienteHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, err
	}

	chaves := make(map[string]*rsa.PublicKey)
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.Use != "sig" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil {
			continue
		}
		chaves[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(new(big.Int).SetBytes(e).Int64()),
		}
	}
	return chaves, nil
}

func decodificar(parte string, destino any) error {
	b, err := base64.RawURLEncoding.DecodeString(parte)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, destino)
}
