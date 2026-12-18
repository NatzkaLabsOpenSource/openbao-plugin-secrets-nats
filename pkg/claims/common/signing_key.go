package common

import "encoding/json"

// SigningKey names a signing key and the algorithm of its nkey.
type SigningKey struct {
	// Name of the signing key, referenced by useSigningKey
	Name string `json:"name"`
	// Algorithm of the signing key: ed25519, mldsa44, mldsa65 or mldsa87
	// +kubebuilder:validation:Optional
	Algorithm string `json:"algorithm,omitempty"`
}

// UnmarshalJSON also accepts a bare name.
func (s *SigningKey) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		*s = SigningKey{Name: name}
		return nil
	}
	type plain SigningKey
	return json.Unmarshal(data, (*plain)(s))
}

// SigningKeyNames returns the names of keys.
func SigningKeyNames(keys []SigningKey) []string {
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k.Name)
	}
	return names
}

// FindSigningKey returns the key named name.
func FindSigningKey(keys []SigningKey, name string) (SigningKey, bool) {
	for _, k := range keys {
		if k.Name == name {
			return k, true
		}
	}
	return SigningKey{}, false
}
