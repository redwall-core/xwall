package xwallclient

import "github.com/redwall-core/xwall/v2/internal/config"

// ValidateURI validates an xwall:// share URI using the canonical xwall URI
// parser and returns the decoded optional fragment node name on success.
func ValidateURI(raw string) (string, error) {
	_, name, err := config.ParseURI(raw)
	if err != nil {
		return "", err
	}
	return name, nil
}
