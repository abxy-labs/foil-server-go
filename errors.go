package foil

import (
	"fmt"
	"strconv"
	"strings"
)

type ConfigurationError struct {
	Message string
}

func (e *ConfigurationError) Error() string {
	return e.Message
}

type TokenVerificationError struct {
	Message string
	Err     error
}

func (e *TokenVerificationError) Error() string {
	return e.Message
}

func (e *TokenVerificationError) Unwrap() error {
	return e.Err
}

type APIError struct {
	Status      int
	Code        string
	Message     string
	RequestID   string
	FieldErrors []FieldError
	DocsURL     string
	Body        map[string]any
	// RetryAfter is the response's Retry-After header in seconds, or nil when
	// the header is missing or is not a non-negative integer.
	RetryAfter *int
}

func (e *APIError) Error() string {
	return e.Message
}

func newGenericAPIError(status int, message string, requestID string, body map[string]any) *APIError {
	return &APIError{
		Status:    status,
		Code:      "request.failed",
		Message:   message,
		RequestID: requestID,
		Body:      body,
	}
}

func wrapInvalidJSONError(err error) *APIError {
	return &APIError{
		Status:  500,
		Code:    "response.invalid_json",
		Message: fmt.Sprintf("Foil API returned invalid JSON: %v", err),
	}
}

// parseRetryAfter reads a Retry-After header given in seconds. It returns nil
// for a missing value, an HTTP date, or anything else that is not a
// non-negative integer.
func parseRetryAfter(value string) *int {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return nil
		}
	}
	seconds, err := strconv.Atoi(value)
	if err != nil {
		return nil
	}
	return &seconds
}
