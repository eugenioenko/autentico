package model

type ApiError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

type ApiResponse[T any] struct {
	Data  T         `json:"data"`
	Error *ApiError `json:"error,omitempty"`
}

type ListResponse[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

type AuthErrorResponse struct {
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// JWKSResponse represents a JSON Web Key Set response for OIDC
type JWKSResponse struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a single JSON Web Key
type JWK struct {
	Crv string `json:"crv,omitempty"` // EC curve (P-256 or P-384)
	X   string `json:"x,omitempty"`   // EC x coordinate (base64url)
	Y   string `json:"y,omitempty"`   // EC y coordinate (base64url)
	Pub string `json:"pub,omitempty"` // AKP public key (base64url, RFC 9964 §3)
	Kty string `json:"kty"`           // Key Type (RSA, EC or AKP)
	Kid string `json:"kid"`           // Key ID
	Use string `json:"use"`           // Public Key Use (e.g., sig)
	Alg string `json:"alg"`           // Algorithm (e.g., RS256)
	N   string `json:"n,omitempty"`   // Modulus (base64url-encoded)
	E   string `json:"e,omitempty"`   // Exponent (base64url-encoded)
}
