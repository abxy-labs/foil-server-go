package foil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

const (
	defaultBaseURL  = "https://api.usefoil.com"
	defaultTimeout  = 30 * time.Second
	sdkClientHeader = "foil-server-go/0.1.0"
)

type Option func(*clientConfig)

type clientConfig struct {
	secretKey  string
	baseURL    string
	timeout    time.Duration
	userAgent  string
	httpClient *http.Client
}

func WithSecretKey(secretKey string) Option {
	return func(cfg *clientConfig) {
		cfg.secretKey = secretKey
	}
}

func WithBaseURL(baseURL string) Option {
	return func(cfg *clientConfig) {
		cfg.baseURL = baseURL
	}
}

func WithTimeout(timeout time.Duration) Option {
	return func(cfg *clientConfig) {
		cfg.timeout = timeout
	}
}

func WithUserAgent(userAgent string) Option {
	return func(cfg *clientConfig) {
		cfg.userAgent = userAgent
	}
}

func WithHTTPClient(client *http.Client) Option {
	return func(cfg *clientConfig) {
		cfg.httpClient = client
	}
}

type Client struct {
	baseURL    string
	secretKey  string
	httpClient *http.Client
	userAgent  string

	Feedback      *FeedbackService
	Sessions      *SessionsService
	Fingerprints  *FingerprintsService
	Organizations *OrganizationsService
	Webhooks      *WebhooksService
}

func NewClient(options ...Option) (*Client, error) {
	cfg := &clientConfig{
		secretKey: os.Getenv("FOIL_SECRET_KEY"),
		baseURL:   defaultBaseURL,
		timeout:   defaultTimeout,
	}

	for _, option := range options {
		option(cfg)
	}

	httpClient := cfg.httpClient
	if httpClient == nil {
		httpClient = &http.Client{}
	} else {
		copied := *httpClient
		httpClient = &copied
	}
	httpClient.Timeout = cfg.timeout

	client := &Client{
		baseURL:    cfg.baseURL,
		secretKey:  cfg.secretKey,
		httpClient: httpClient,
		userAgent:  cfg.userAgent,
	}
	client.Feedback = &FeedbackService{client: client, Batches: &FeedbackBatchesService{client: client}}
	client.Sessions = &SessionsService{client: client}
	client.Fingerprints = &FingerprintsService{client: client}
	client.Organizations = &OrganizationsService{client: client}
	client.Organizations.APIKeys = &APIKeysService{client: client}
	client.Webhooks = &WebhooksService{client: client}
	return client, nil
}

func (c *Client) buildURL(path string, query map[string]string) (string, error) {
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return "", err
	}
	relative, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	resolved := base.ResolveReference(relative)
	values := resolved.Query()
	for key, value := range query {
		if value == "" {
			continue
		}
		values.Set(key, value)
	}
	resolved.RawQuery = values.Encode()
	return resolved.String(), nil
}

func (c *Client) doJSON(ctx context.Context, method string, path string, query map[string]string, body any, out any) error {
	return c.doJSONWithHTTPClient(ctx, c.httpClient, method, path, query, body, out)
}

func (c *Client) doJSONWithHTTPClient(ctx context.Context, httpClient *http.Client, method string, path string, query map[string]string, body any, out any) error {
	var requestBody io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		requestBody = bytes.NewReader(payload)
	}

	rawURL, err := c.buildURL(path, query)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, rawURL, requestBody)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Foil-Client", sdkClientHeader)
	if c.userAgent != "" {
		request.Header.Set("User-Agent", c.userAgent)
	}
	if c.secretKey == "" {
		return &ConfigurationError{
			Message: "Missing Foil secret key. Pass WithSecretKey or set FOIL_SECRET_KEY.",
		}
	}
	request.Header.Set("Authorization", "Bearer "+c.secretKey)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	response, err := httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}

	if response.StatusCode >= 400 {
		apiErr := parseAPIError(response.StatusCode, response.Header.Get("x-request-id"), responseBody, response.Status)
		apiErr.RetryAfter = parseRetryAfter(response.Header.Get("Retry-After"))
		return apiErr
	}

	if out == nil || response.StatusCode == http.StatusNoContent || len(responseBody) == 0 {
		return nil
	}

	if err := json.Unmarshal(responseBody, out); err != nil {
		return wrapInvalidJSONError(err)
	}
	return nil
}

func parseAPIError(status int, requestID string, body []byte, fallbackMessage string) *APIError {
	payload := map[string]any{}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &payload)
	}

	var envelope apiErrorEnvelope
	if err := json.Unmarshal(body, &envelope); err == nil && envelope.Error.Code != "" {
		if requestID == "" {
			requestID = envelope.Error.RequestID
		}
		return &APIError{
			Status:      status,
			Code:        envelope.Error.Code,
			Message:     envelope.Error.Message,
			RequestID:   requestID,
			FieldErrors: envelope.Error.Details.Fields,
			DocsURL:     envelope.Error.DocsURL,
			Body:        payload,
		}
	}

	return newGenericAPIError(status, fallbackMessage, requestID, payload)
}

func normalizeList[T any](envelope resourceListEnvelope[T]) ListResult[T] {
	return ListResult[T]{
		Items:      envelope.Data,
		Limit:      envelope.Pagination.Limit,
		HasMore:    envelope.Pagination.HasMore,
		NextCursor: envelope.Pagination.NextCursor,
	}
}

type SessionsService struct {
	client *Client
}

func (s *SessionsService) List(ctx context.Context, params SessionListParams) (ListResult[SessionSummary], error) {
	var envelope resourceListEnvelope[SessionSummary]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/sessions", map[string]string{
		"limit":                 intToString(params.Limit),
		"cursor":                params.Cursor,
		"verdict":               params.Verdict,
		"search":                params.Search,
		"client_user_id":        params.ClientUserID,
		"client_application_id": params.ClientApplicationID,
		"client_session_id":     params.ClientSessionID,
	}, nil, &envelope)
	if err != nil {
		return ListResult[SessionSummary]{}, err
	}
	return normalizeList(envelope), nil
}

func (s *SessionsService) Get(ctx context.Context, sessionID string) (SessionDetail, error) {
	var envelope resourceEnvelope[*SessionDetail]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/sessions/"+url.PathEscape(sessionID), nil, nil, &envelope)
	if err != nil {
		return SessionDetail{}, err
	}
	if envelope.Data == nil {
		return SessionDetail{}, wrapInvalidJSONError(errors.New("missing session data"))
	}
	return *envelope.Data, nil
}

// Evaluate returns the session with its decision, waiting on the server up to
// params.TimeoutMS (default 5000) for it. When the wait ends first, the result
// has Status SessionEvaluationStatusPending and you can call Evaluate again.
// Client identifiers in params are saved before the wait starts.
//
// The HTTP timeout for this call is extended to at least the server wait plus
// 10 seconds, so the call does not time out before the server answers. Evaluate
// does not retry.
func (s *SessionsService) Evaluate(ctx context.Context, sessionID string, params SessionEvaluateParams) (SessionEvaluation, error) {
	var envelope resourceEnvelope[SessionEvaluation]
	err := s.client.doJSONWithHTTPClient(
		ctx,
		s.client.httpClientWithTimeout(evaluateHTTPTimeout(s.client.httpClient.Timeout, params.TimeoutMS)),
		http.MethodPost,
		"/v1/sessions/"+url.PathEscape(sessionID)+"/evaluate",
		nil,
		params,
		&envelope,
	)
	if err != nil {
		return SessionEvaluation{}, err
	}
	return envelope.Data, nil
}

const (
	defaultEvaluateTimeoutMS = 5000
	evaluateTimeoutMargin    = 10 * time.Second
)

// evaluateHTTPTimeout returns the HTTP timeout for an evaluate call: the
// configured timeout, raised to the server wait plus a margin when that is
// longer. A configured timeout of 0 means no timeout and is kept.
func evaluateHTTPTimeout(configured time.Duration, timeoutMS *int) time.Duration {
	if configured <= 0 {
		return configured
	}
	waitMS := defaultEvaluateTimeoutMS
	if timeoutMS != nil {
		waitMS = *timeoutMS
	}
	return max(configured, time.Duration(waitMS)*time.Millisecond+evaluateTimeoutMargin)
}

// httpClientWithTimeout returns the client's HTTP client, or a shallow copy
// with a different timeout, without changing the client used by other calls.
func (c *Client) httpClientWithTimeout(timeout time.Duration) *http.Client {
	if c.httpClient.Timeout == timeout {
		return c.httpClient
	}
	copied := *c.httpClient
	copied.Timeout = timeout
	return &copied
}

func (s *SessionsService) updateSession(ctx context.Context, sessionID string, body map[string]any) (SessionDetail, error) {
	var envelope resourceEnvelope[SessionDetail]
	err := s.client.doJSON(
		ctx,
		http.MethodPatch,
		"/v1/sessions/"+url.PathEscape(sessionID),
		nil,
		body,
		&envelope,
	)
	if err != nil {
		return SessionDetail{}, err
	}
	return envelope.Data, nil
}

func (s *SessionsService) AttachClientUser(ctx context.Context, sessionID string, clientUserID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_user_id": clientUserID})
}

func (s *SessionsService) ClearClientUser(ctx context.Context, sessionID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_user_id": nil})
}

func (s *SessionsService) AttachClientApplication(ctx context.Context, sessionID string, clientApplicationID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_application_id": clientApplicationID})
}

func (s *SessionsService) ClearClientApplication(ctx context.Context, sessionID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_application_id": nil})
}

func (s *SessionsService) AttachClientSession(ctx context.Context, sessionID string, clientSessionID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_session_id": clientSessionID})
}

func (s *SessionsService) ClearClientSession(ctx context.Context, sessionID string) (SessionDetail, error) {
	return s.updateSession(ctx, sessionID, map[string]any{"client_session_id": nil})
}

func (s *SessionsService) Iter(ctx context.Context, params SessionListParams, yield func(SessionSummary) error) error {
	cursor := params.Cursor
	for {
		page, err := s.List(ctx, SessionListParams{
			Limit:               params.Limit,
			Cursor:              cursor,
			Verdict:             params.Verdict,
			Search:              params.Search,
			ClientUserID:        params.ClientUserID,
			ClientApplicationID: params.ClientApplicationID,
			ClientSessionID:     params.ClientSessionID,
		})
		if err != nil {
			return err
		}
		for _, item := range page.Items {
			if err := yield(item); err != nil {
				return err
			}
		}
		if !page.HasMore || page.NextCursor == "" {
			return nil
		}
		cursor = page.NextCursor
	}
}

type FingerprintsService struct {
	client *Client
}

func (s *FingerprintsService) List(ctx context.Context, params FingerprintListParams) (ListResult[VisitorFingerprintSummary], error) {
	var envelope resourceListEnvelope[VisitorFingerprintSummary]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/fingerprints", map[string]string{
		"limit":  intToString(params.Limit),
		"cursor": params.Cursor,
		"search": params.Search,
		"sort":   params.Sort,
	}, nil, &envelope)
	if err != nil {
		return ListResult[VisitorFingerprintSummary]{}, err
	}
	return normalizeList(envelope), nil
}

func (s *FingerprintsService) Get(ctx context.Context, visitorID string) (VisitorFingerprintDetail, error) {
	var envelope resourceEnvelope[VisitorFingerprintDetail]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/fingerprints/"+url.PathEscape(visitorID), nil, nil, &envelope)
	if err != nil {
		return VisitorFingerprintDetail{}, err
	}
	return envelope.Data, nil
}

func (s *FingerprintsService) Iter(ctx context.Context, params FingerprintListParams, yield func(VisitorFingerprintSummary) error) error {
	cursor := params.Cursor
	for {
		page, err := s.List(ctx, FingerprintListParams{
			Limit:  params.Limit,
			Cursor: cursor,
			Search: params.Search,
			Sort:   params.Sort,
		})
		if err != nil {
			return err
		}
		for _, item := range page.Items {
			if err := yield(item); err != nil {
				return err
			}
		}
		if !page.HasMore || page.NextCursor == "" {
			return nil
		}
		cursor = page.NextCursor
	}
}

type OrganizationsService struct {
	client  *Client
	APIKeys *APIKeysService
}

func (s *OrganizationsService) Create(ctx context.Context, params CreateOrganizationParams) (Organization, error) {
	var envelope resourceEnvelope[Organization]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/organizations", nil, params, &envelope)
	if err != nil {
		return Organization{}, err
	}
	return envelope.Data, nil
}

func (s *OrganizationsService) Get(ctx context.Context, organizationID string) (Organization, error) {
	var envelope resourceEnvelope[Organization]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/organizations/"+url.PathEscape(organizationID), nil, nil, &envelope)
	if err != nil {
		return Organization{}, err
	}
	return envelope.Data, nil
}

func (s *OrganizationsService) Update(ctx context.Context, organizationID string, params UpdateOrganizationParams) (Organization, error) {
	var envelope resourceEnvelope[Organization]
	err := s.client.doJSON(ctx, http.MethodPatch, "/v1/organizations/"+url.PathEscape(organizationID), nil, params, &envelope)
	if err != nil {
		return Organization{}, err
	}
	return envelope.Data, nil
}

type APIKeysService struct {
	client *Client
}

func (s *APIKeysService) Create(ctx context.Context, organizationID string, params CreateAPIKeyParams) (IssuedAPIKey, error) {
	var envelope resourceEnvelope[IssuedAPIKey]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys", nil, params, &envelope)
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return envelope.Data, nil
}

func (s *APIKeysService) List(ctx context.Context, organizationID string, params APIKeyListParams) (ListResult[APIKey], error) {
	var envelope resourceListEnvelope[APIKey]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys", map[string]string{
		"limit":  intToString(params.Limit),
		"cursor": params.Cursor,
	}, nil, &envelope)
	if err != nil {
		return ListResult[APIKey]{}, err
	}
	return normalizeList(envelope), nil
}

func (s *APIKeysService) Update(ctx context.Context, organizationID string, keyID string, params UpdateAPIKeyParams) (APIKey, error) {
	var envelope resourceEnvelope[APIKey]
	err := s.client.doJSON(ctx, http.MethodPatch, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys/"+url.PathEscape(keyID), nil, params, &envelope)
	if err != nil {
		return APIKey{}, err
	}
	return envelope.Data, nil
}

// ClearExpiresAt removes a secret key's expiry.
func (s *APIKeysService) ClearExpiresAt(ctx context.Context, organizationID string, keyID string) (APIKey, error) {
	var envelope resourceEnvelope[APIKey]
	err := s.client.doJSON(ctx, http.MethodPatch, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys/"+url.PathEscape(keyID), nil, map[string]any{"expires_at": nil}, &envelope)
	if err != nil {
		return APIKey{}, err
	}
	return envelope.Data, nil
}

func (s *APIKeysService) Revoke(ctx context.Context, organizationID string, keyID string) (APIKey, error) {
	var envelope resourceEnvelope[APIKey]
	err := s.client.doJSON(ctx, http.MethodDelete, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys/"+url.PathEscape(keyID), nil, nil, &envelope)
	if err != nil {
		return APIKey{}, err
	}
	return envelope.Data, nil
}

func (s *APIKeysService) Rotate(ctx context.Context, organizationID string, keyID string) (IssuedAPIKey, error) {
	var envelope resourceEnvelope[IssuedAPIKey]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/organizations/"+url.PathEscape(organizationID)+"/api-keys/"+url.PathEscape(keyID)+"/rotations", nil, nil, &envelope)
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return envelope.Data, nil
}

func intToString(value int) string {
	if value == 0 {
		return ""
	}
	return strconv.Itoa(value)
}
