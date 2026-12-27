package foil

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeJSON(t *testing.T, writer http.ResponseWriter, status int, body any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if body != nil {
		if err := json.NewEncoder(writer).Encode(body); err != nil {
			t.Fatalf("encode response: %v", err)
		}
	}
}

func ptr[T any](value T) *T {
	return &value
}

func TestClientUsesEnvSecretFallback(t *testing.T) {
	original := os.Getenv("FOIL_SECRET_KEY")
	defer os.Setenv("FOIL_SECRET_KEY", original)
	if err := os.Setenv("FOIL_SECRET_KEY", "sk_env_default"); err != nil {
		t.Fatal(err)
	}

	fixture := loadFixture[resourceListEnvelope[SessionSummary]](t, "api/sessions/list.json")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(t, writer, http.StatusOK, fixture)
	}))
	defer server.Close()

	client, err := NewClient(WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	page, err := client.Sessions.List(context.Background(), SessionListParams{})
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("expected one session, got %d", len(page.Items))
	}
}

func TestClientMissingSecretDefersErrorUntilRequest(t *testing.T) {
	original := os.Getenv("FOIL_SECRET_KEY")
	defer os.Setenv("FOIL_SECRET_KEY", original)
	_ = os.Unsetenv("FOIL_SECRET_KEY")

	client, err := NewClient()
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	if client.Sessions == nil {
		t.Fatal("expected sessions resource to be initialized")
	}
}

func TestSecretEndpointsFailAtRequestTimeWhenNoSecretIsConfigured(t *testing.T) {
	original := os.Getenv("FOIL_SECRET_KEY")
	defer os.Setenv("FOIL_SECRET_KEY", original)
	_ = os.Unsetenv("FOIL_SECRET_KEY")

	client, err := NewClient()
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	if _, err := client.Sessions.List(context.Background(), SessionListParams{}); err == nil {
		t.Fatal("expected missing secret error")
	}
}

func TestClientAppliesBaseURLTimeoutAndHeaders(t *testing.T) {
	fixture := loadFixture[resourceListEnvelope[SessionSummary]](t, "api/sessions/list.json")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.String() != "/v1/sessions?limit=5" {
			t.Fatalf("unexpected path %s", request.URL.String())
		}
		if got := request.Header.Get("Authorization"); got != "Bearer sk_live_test" {
			t.Fatalf("unexpected auth header %s", got)
		}
		if got := request.Header.Get("X-Foil-Client"); got != "foil-server-go/0.1.0" {
			t.Fatalf("unexpected client header %s", got)
		}
		if got := request.Header.Get("User-Agent"); got != "custom-foil-go" {
			t.Fatalf("unexpected user agent %s", got)
		}
		writeJSON(t, writer, http.StatusOK, fixture)
	}))
	defer server.Close()

	client, err := NewClient(
		WithSecretKey("sk_live_test"),
		WithBaseURL(server.URL),
		WithHTTPClient(server.Client()),
		WithTimeout(5*time.Second),
		WithUserAgent("custom-foil-go"),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if client.httpClient.Timeout != 5*time.Second {
		t.Fatalf("expected 5s timeout, got %s", client.httpClient.Timeout)
	}

	if _, err := client.Sessions.List(context.Background(), SessionListParams{Limit: 5}); err != nil {
		t.Fatalf("list sessions: %v", err)
	}
}

func TestSessionsFingerprintsOrganizationsAndAPIKeys(t *testing.T) {
	sessionList := loadFixture[resourceListEnvelope[SessionSummary]](t, "api/sessions/list.json")
	sessionDetail := loadFixture[resourceEnvelope[SessionDetail]](t, "api/sessions/detail.json")
	fingerprintList := loadFixture[resourceListEnvelope[VisitorFingerprintSummary]](t, "api/fingerprints/list.json")
	fingerprintDetail := loadFixture[resourceEnvelope[VisitorFingerprintDetail]](t, "api/fingerprints/detail.json")
	organizationGet := loadFixture[resourceEnvelope[Organization]](t, "api/organizations/organization.json")
	organizationCreate := loadFixture[resourceEnvelope[Organization]](t, "api/organizations/organization-create.json")
	organizationUpdate := loadFixture[resourceEnvelope[Organization]](t, "api/organizations/organization-update.json")
	apiKeyCreate := loadFixture[resourceEnvelope[IssuedAPIKey]](t, "api/organizations/api-key-create.json")
	apiKeyList := loadFixture[resourceListEnvelope[APIKey]](t, "api/organizations/api-key-list.json")
	apiKeyUpdate := loadFixture[resourceEnvelope[APIKey]](t, "api/organizations/api-key-update.json")
	apiKeyRotate := loadFixture[resourceEnvelope[IssuedAPIKey]](t, "api/organizations/api-key-rotate.json")
	var sessionPatchBodies []map[string]any
	var sessionListQueries []url.Values

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.URL.Path == "/v1/sessions":
			sessionListQueries = append(sessionListQueries, request.URL.Query())
			if request.URL.Query().Get("cursor") == "" {
				writeJSON(t, writer, http.StatusOK, sessionList)
				return
			}
			secondPage := resourceListEnvelope[SessionSummary]{
				Data: []SessionSummary{
					{
						Object:    "session",
						ID:        "sid_123456789abcdefghjkmnpqrst",
						CreatedAt: sessionList.Data[0].CreatedAt,
						LatestDecision: Decision{
							EventID:              "evt_3456789abcdefghjkmnpqrstvw",
							Verdict:              sessionList.Data[0].LatestDecision.Verdict,
							RiskScore:            sessionList.Data[0].LatestDecision.RiskScore,
							Phase:                sessionList.Data[0].LatestDecision.Phase,
							IsProvisional:        sessionList.Data[0].LatestDecision.IsProvisional,
							Manipulation:         sessionList.Data[0].LatestDecision.Manipulation,
							EvaluationDurationMS: sessionList.Data[0].LatestDecision.EvaluationDurationMS,
							EvaluatedAt:          "2026-03-24T20:01:05.000Z",
						},
						VisitorFingerprint: sessionList.Data[0].VisitorFingerprint,
					},
				},
				Pagination: pagination{Limit: 50, HasMore: false},
				Meta:       meta{RequestID: "req_0123456789abcdef0123456789abcdef"},
			}
			writeJSON(t, writer, http.StatusOK, secondPage)
		case request.URL.Path == "/v1/sessions/sid_0123456789abcdefghjkmnpqrs" && request.Method == http.MethodPatch:
			var body map[string]any
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatalf("decode session patch: %v", err)
			}
			sessionPatchBodies = append(sessionPatchBodies, body)
			writeJSON(t, writer, http.StatusOK, sessionDetail)
		case request.URL.Path == "/v1/sessions/sid_0123456789abcdefghjkmnpqrs":
			writeJSON(t, writer, http.StatusOK, sessionDetail)
		case request.URL.Path == "/v1/fingerprints":
			writeJSON(t, writer, http.StatusOK, fingerprintList)
		case request.URL.Path == "/v1/fingerprints/vid_456789abcdefghjkmnpqrstvwx":
			writeJSON(t, writer, http.StatusOK, fingerprintDetail)
		case request.URL.Path == "/v1/organizations" && request.Method == http.MethodPost:
			writeJSON(t, writer, http.StatusCreated, organizationCreate)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy" && request.Method == http.MethodGet:
			writeJSON(t, writer, http.StatusOK, organizationGet)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy" && request.Method == http.MethodPatch:
			writeJSON(t, writer, http.StatusOK, organizationUpdate)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys" && request.Method == http.MethodPost:
			writeJSON(t, writer, http.StatusCreated, apiKeyCreate)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys" && request.Method == http.MethodGet:
			writeJSON(t, writer, http.StatusOK, apiKeyList)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz/rotations":
			writeJSON(t, writer, http.StatusCreated, apiKeyRotate)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz" && request.Method == http.MethodPatch:
			writeJSON(t, writer, http.StatusOK, apiKeyUpdate)
		case request.URL.Path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz":
			revokeFixture := loadFixture[resourceEnvelope[APIKey]](t, "api/organizations/api-key-revoke.json")
			writeJSON(t, writer, http.StatusOK, revokeFixture)
		default:
			t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	page, err := client.Sessions.List(context.Background(), SessionListParams{Verdict: "bot", Limit: 25})
	if err != nil || page.NextCursor == "" || !page.HasMore {
		t.Fatalf("unexpected session list result: %#v, err=%v", page, err)
	}
	if len(sessionListQueries) != 1 || sessionListQueries[0].Has("client_user_id") || sessionListQueries[0].Has("client_application_id") || sessionListQueries[0].Has("client_session_id") {
		t.Fatalf("unfiltered session list should not send client filters, got %#v", sessionListQueries)
	}

	var sessionIDs []string
	err = client.Sessions.Iter(context.Background(), SessionListParams{}, func(item SessionSummary) error {
		sessionIDs = append(sessionIDs, item.ID)
		return nil
	})
	if err != nil {
		t.Fatalf("iterate sessions: %v", err)
	}
	if len(sessionIDs) != 2 {
		t.Fatalf("expected 2 session ids, got %d", len(sessionIDs))
	}

	sessionListQueries = nil
	filtered, err := client.Sessions.List(context.Background(), SessionListParams{
		ClientUserID:        "user_123",
		ClientApplicationID: "app_123",
		ClientSessionID:     "sess_123",
		Limit:               10,
	})
	if err != nil || len(filtered.Items) != 1 {
		t.Fatalf("unexpected filtered session list %#v err=%v", filtered, err)
	}
	if len(sessionListQueries) != 1 ||
		sessionListQueries[0].Get("client_user_id") != "user_123" ||
		sessionListQueries[0].Get("client_application_id") != "app_123" ||
		sessionListQueries[0].Get("client_session_id") != "sess_123" ||
		sessionListQueries[0].Get("limit") != "10" {
		t.Fatalf("unexpected filtered session list query %#v", sessionListQueries)
	}

	sessionListQueries = nil
	err = client.Sessions.Iter(context.Background(), SessionListParams{ClientUserID: "user_123", ClientApplicationID: "app_123", ClientSessionID: "sess_123"}, func(SessionSummary) error {
		return nil
	})
	if err != nil {
		t.Fatalf("iterate filtered sessions: %v", err)
	}
	if len(sessionListQueries) != 2 {
		t.Fatalf("expected 2 filtered session pages, got %#v", sessionListQueries)
	}
	for _, query := range sessionListQueries {
		if query.Get("client_user_id") != "user_123" || query.Get("client_application_id") != "app_123" || query.Get("client_session_id") != "sess_123" {
			t.Fatalf("Iter should carry client filters on every page, got %#v", sessionListQueries)
		}
	}

	session, err := client.Sessions.Get(context.Background(), "sid_0123456789abcdefghjkmnpqrs")
	if err != nil || session.ID != "sid_0123456789abcdefghjkmnpqrs" {
		t.Fatalf("unexpected session detail %#v err=%v", session, err)
	}
	if session.ClientUserID == nil || *session.ClientUserID != "user_123" {
		t.Fatalf("unexpected client user id %#v", session.ClientUserID)
	}
	if _, err := client.Sessions.AttachClientUser(context.Background(), "sid_0123456789abcdefghjkmnpqrs", "user_123"); err != nil {
		t.Fatalf("attach client user: %v", err)
	}
	if _, err := client.Sessions.ClearClientUser(context.Background(), "sid_0123456789abcdefghjkmnpqrs"); err != nil {
		t.Fatalf("clear client user: %v", err)
	}
	if session.ClientApplicationID == nil || *session.ClientApplicationID != "app_123" {
		t.Fatalf("unexpected client application id %#v", session.ClientApplicationID)
	}
	if _, err := client.Sessions.AttachClientApplication(context.Background(), "sid_0123456789abcdefghjkmnpqrs", "app_123"); err != nil {
		t.Fatalf("attach client application: %v", err)
	}
	if _, err := client.Sessions.ClearClientApplication(context.Background(), "sid_0123456789abcdefghjkmnpqrs"); err != nil {
		t.Fatalf("clear client application: %v", err)
	}
	if session.ClientSessionID == nil || *session.ClientSessionID != "sess_123" {
		t.Fatalf("unexpected client session id %#v", session.ClientSessionID)
	}
	if _, err := client.Sessions.AttachClientSession(context.Background(), "sid_0123456789abcdefghjkmnpqrs", "sess_123"); err != nil {
		t.Fatalf("attach client session: %v", err)
	}
	if _, err := client.Sessions.ClearClientSession(context.Background(), "sid_0123456789abcdefghjkmnpqrs"); err != nil {
		t.Fatalf("clear client session: %v", err)
	}
	if !reflect.DeepEqual(sessionPatchBodies, []map[string]any{
		{"client_user_id": "user_123"},
		{"client_user_id": nil},
		{"client_application_id": "app_123"},
		{"client_application_id": nil},
		{"client_session_id": "sess_123"},
		{"client_session_id": nil},
	}) {
		t.Fatalf("unexpected session patch bodies %#v", sessionPatchBodies)
	}
	if session.NativeRuntimeIntegrity != nil || session.NativeApp != nil || session.NativeCarrier != nil || session.NativeMotionPrint != nil || session.DeviceIdentity != nil || session.InstallID != nil {
		t.Fatalf("expected null native session fields, got %#v", session)
	}
	if session.ClientTelemetry.Graphics.WebGL.WebGL2ParametersHash != "webgl2_456" {
		t.Fatalf("unexpected webgl2 parameters hash %#v", session.ClientTelemetry.Graphics.WebGL.WebGL2ParametersHash)
	}
	if visitor := session.VisitorFingerprint; visitor == nil ||
		visitor.Resolution.Method == nil || *visitor.Resolution.Method != VisitorResolutionMethodContinuity ||
		visitor.Lifecycle.ResolutionCount == nil || *visitor.Lifecycle.ResolutionCount != 14 {
		t.Fatalf("unexpected visitor fingerprint %#v", session.VisitorFingerprint)
	}
	if ja4 := session.ConnectionFingerprint.JA4; ja4.MatchSource == nil || *ja4.MatchSource != JA4MatchSourceFullJA4 ||
		ja4.Reference == nil || ja4.Reference.SampleSize == nil || *ja4.Reference.SampleSize != 1 {
		t.Fatalf("unexpected ja4 fingerprint %#v", session.ConnectionFingerprint.JA4)
	}
	if len(session.SignalsFired) == 0 || session.SignalsFired[0].Strength != SessionSignalStrengthDefinitive {
		t.Fatalf("unexpected signals fired %#v", session.SignalsFired)
	}

	fingerprints, err := client.Fingerprints.List(context.Background(), FingerprintListParams{})
	if err != nil || len(fingerprints.Items) != 1 {
		t.Fatalf("unexpected fingerprint list %#v err=%v", fingerprints, err)
	}
	fingerprint, err := client.Fingerprints.Get(context.Background(), "vid_456789abcdefghjkmnpqrstvwx")
	if err != nil || fingerprint.ID != "vid_456789abcdefghjkmnpqrstvwx" {
		t.Fatalf("unexpected fingerprint detail %#v err=%v", fingerprint, err)
	}

	organization, err := client.Organizations.Get(context.Background(), "org_56789abcdefghjkmnpqrstvwxy")
	if err != nil || organization.ID != "org_56789abcdefghjkmnpqrstvwxy" {
		t.Fatalf("unexpected organization %#v err=%v", organization, err)
	}
	createdOrganization, err := client.Organizations.Create(context.Background(), CreateOrganizationParams{Name: "Example Organization", Slug: "example-organization"})
	if err != nil || createdOrganization.ID != "org_56789abcdefghjkmnpqrstvwxy" {
		t.Fatalf("unexpected created organization %#v err=%v", createdOrganization, err)
	}
	updatedOrganization, err := client.Organizations.Update(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", UpdateOrganizationParams{Name: "Updated Example Organization"})
	if err != nil || updatedOrganization.Name != "Example Organization" {
		t.Fatalf("unexpected updated organization %#v err=%v", updatedOrganization, err)
	}
	createdKey, err := client.Organizations.APIKeys.Create(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", CreateAPIKeyParams{Name: "Production Backend"})
	if err != nil || createdKey.RevealedKey != "sk_live_[example_secret_key]" {
		t.Fatalf("unexpected created api key %#v err=%v", createdKey, err)
	}
	keys, err := client.Organizations.APIKeys.List(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", APIKeyListParams{})
	if err != nil || len(keys.Items) != 1 {
		t.Fatalf("unexpected api key list %#v err=%v", keys, err)
	}
	updatedKey, err := client.Organizations.APIKeys.Update(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", "key_6789abcdefghjkmnpqrstvwxyz", UpdateAPIKeyParams{Name: "Updated Web App"})
	if err != nil || updatedKey.Name != "Updated Web App" {
		t.Fatalf("unexpected updated api key %#v err=%v", updatedKey, err)
	}
	revokedKey, err := client.Organizations.APIKeys.Revoke(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", "key_6789abcdefghjkmnpqrstvwxyz")
	if err != nil || revokedKey.ID != "key_6789abcdefghjkmnpqrstvwxyz" {
		t.Fatalf("unexpected revoked api key %#v err=%v", revokedKey, err)
	}
	rotatedKey, err := client.Organizations.APIKeys.Rotate(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", "key_6789abcdefghjkmnpqrstvwxyz")
	if err != nil || rotatedKey.RevealedKey != "sk_live_[rotated_example_secret_key]" {
		t.Fatalf("unexpected rotated api key %#v err=%v", rotatedKey, err)
	}
}

func TestWebhooksUseEventHistoryEndpoints(t *testing.T) {
	delivery := WebhookDelivery{
		Object:         "webhook_delivery",
		ID:             "wdlv_0123456789abcdef0123456789abcdef",
		EventID:        "wevt_0123456789abcdef0123456789abcdef",
		EndpointID:     "we_0123456789abcdef0123456789abcdef",
		EventType:      "session.result.persisted",
		Status:         "succeeded",
		Attempts:       1,
		ResponseStatus: ptr(200),
		ResponseBody:   ptr("{}"),
		CreatedAt:      "2026-03-24T20:00:00.000Z",
		UpdatedAt:      "2026-03-24T20:00:05.000Z",
	}
	event := Event{
		Object:            "event",
		ID:                "wevt_0123456789abcdef0123456789abcdef",
		Type:              "session.result.persisted",
		Subject:           EventSubject{Type: "session", ID: "sid_0123456789abcdefghjkmnpqrs"},
		Data:              map[string]any{"source": "waitForFingerprint"},
		WebhookDeliveries: []WebhookDelivery{delivery},
		CreatedAt:         "2026-03-24T20:00:00.000Z",
	}
	listResponse := resourceListEnvelope[Event]{
		Data:       []Event{event},
		Pagination: pagination{Limit: 25, HasMore: false},
		Meta:       meta{RequestID: "req_0123456789abcdef0123456789abcdef"},
	}
	detailResponse := resourceEnvelope[Event]{
		Data: event,
		Meta: meta{RequestID: "req_0123456789abcdef0123456789abcdef"},
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Authorization"); got != "Bearer sk_live_test" {
			t.Fatalf("unexpected auth header %q", got)
		}
		switch request.URL.Path {
		case "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/events":
			if got := request.URL.Query().Get("endpoint_id"); got != "we_0123456789abcdef0123456789abcdef" {
				t.Fatalf("unexpected endpoint_id %q", got)
			}
			if got := request.URL.Query().Get("type"); got != "session.result.persisted" {
				t.Fatalf("unexpected type %q", got)
			}
			writeJSON(t, writer, http.StatusOK, listResponse)
		case "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/events/wevt_0123456789abcdef0123456789abcdef":
			writeJSON(t, writer, http.StatusOK, detailResponse)
		default:
			t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	events, err := client.Webhooks.ListEvents(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", EventListParams{
		EndpointID: "we_0123456789abcdef0123456789abcdef",
		Type:       "session.result.persisted",
		Limit:      25,
	})
	if err != nil || len(events.Items) != 1 || events.Items[0].Subject.ID != "sid_0123456789abcdefghjkmnpqrs" {
		t.Fatalf("unexpected events %#v err=%v", events, err)
	}
	if events.Items[0].WebhookDeliveries[0].Status != "succeeded" {
		t.Fatalf("unexpected delivery status %q", events.Items[0].WebhookDeliveries[0].Status)
	}

	fetched, err := client.Webhooks.RetrieveEvent(context.Background(), "org_56789abcdefghjkmnpqrstvwxy", "wevt_0123456789abcdef0123456789abcdef")
	if err != nil || fetched.Type != "session.result.persisted" {
		t.Fatalf("unexpected event %#v err=%v", fetched, err)
	}
}

func TestAPIErrorsAreParsed(t *testing.T) {
	fixtures := []string{
		"errors/missing-api-key.json",
		"errors/invalid-api-key.json",
		"errors/validation-error.json",
		"errors/not-found.json",
	}

	for _, fixturePath := range fixtures {
		t.Run(fixturePath, func(t *testing.T) {
			fixture := loadFixture[apiErrorEnvelope](t, fixturePath)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("x-request-id", fixture.Error.RequestID)
				writeJSON(t, writer, fixture.Error.Status, fixture)
			}))
			defer server.Close()

			client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
			if err != nil {
				t.Fatalf("new client: %v", err)
			}

			_, err = client.Sessions.List(context.Background(), SessionListParams{Limit: 999})
			apiErr, ok := err.(*APIError)
			if !ok {
				t.Fatalf("expected APIError, got %T", err)
			}
			if apiErr.Code != fixture.Error.Code || apiErr.RequestID != fixture.Error.RequestID {
				t.Fatalf("unexpected api error %#v", apiErr)
			}
		})
	}
}

func readFixtureBytes(t *testing.T, relativePath string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("spec", "fixtures", filepath.FromSlash(relativePath)))
	if err != nil {
		t.Fatalf("read fixture %s: %v", relativePath, err)
	}
	return body
}

func TestSessionsEvaluateSendsOnlyGivenKeys(t *testing.T) {
	ready := readFixtureBytes(t, "api/sessions/evaluate-ready.json")
	type capturedRequest struct {
		method      string
		requestURI  string
		auth        string
		contentType string
		body        map[string]any
	}
	var captured []capturedRequest

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatalf("decode evaluate body: %v", err)
		}
		captured = append(captured, capturedRequest{
			method:      request.Method,
			requestURI:  request.RequestURI,
			auth:        request.Header.Get("Authorization"),
			contentType: request.Header.Get("Content-Type"),
			body:        body,
		})
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(ready)
	}))
	defer server.Close()

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx := context.Background()
	if _, err := client.Sessions.Evaluate(ctx, "sid_0123456789abcdefghjkmnpqrs", SessionEvaluateParams{}); err != nil {
		t.Fatalf("evaluate with no params: %v", err)
	}
	if _, err := client.Sessions.Evaluate(ctx, "sid_0123456789abcdefghjkmnpqrs", SessionEvaluateParams{
		WaitFor:             SessionEvaluateWaitForFingerprint,
		TimeoutMS:           ptr(1500),
		ClientUserID:        "user_123",
		ClientApplicationID: "app_123",
		ClientSessionID:     "sess_123",
	}); err != nil {
		t.Fatalf("evaluate with all params: %v", err)
	}
	if _, err := client.Sessions.Evaluate(ctx, "sid_0123456789abcdefghjkmnpqrs", SessionEvaluateParams{
		TimeoutMS:    ptr(0),
		ClientUserID: "user_123",
	}); err != nil {
		t.Fatalf("evaluate with timeout 0: %v", err)
	}
	if _, err := client.Sessions.Evaluate(ctx, "sid/needs escaping", SessionEvaluateParams{}); err != nil {
		t.Fatalf("evaluate with escaped id: %v", err)
	}

	if len(captured) != 4 {
		t.Fatalf("expected 4 evaluate requests, got %d", len(captured))
	}
	for _, request := range captured {
		if request.method != http.MethodPost {
			t.Fatalf("unexpected method %s", request.method)
		}
		if request.auth != "Bearer sk_live_test" {
			t.Fatalf("unexpected auth header %q", request.auth)
		}
		if request.contentType != "application/json" {
			t.Fatalf("unexpected content type %q", request.contentType)
		}
	}
	for index, want := range []string{
		"/v1/sessions/sid_0123456789abcdefghjkmnpqrs/evaluate",
		"/v1/sessions/sid_0123456789abcdefghjkmnpqrs/evaluate",
		"/v1/sessions/sid_0123456789abcdefghjkmnpqrs/evaluate",
		"/v1/sessions/sid%2Fneeds%20escaping/evaluate",
	} {
		if captured[index].requestURI != want {
			t.Fatalf("request %d path = %s, want %s", index, captured[index].requestURI, want)
		}
	}
	wantBodies := []map[string]any{
		{},
		{
			"wait_for":              "fingerprint",
			"timeout_ms":            float64(1500),
			"client_user_id":        "user_123",
			"client_application_id": "app_123",
			"client_session_id":     "sess_123",
		},
		{"timeout_ms": float64(0), "client_user_id": "user_123"},
		{},
	}
	for index, want := range wantBodies {
		if !reflect.DeepEqual(captured[index].body, want) {
			t.Fatalf("request %d body = %#v, want %#v", index, captured[index].body, want)
		}
	}
}

func TestSessionsEvaluateParsesReadyAndPendingFixtures(t *testing.T) {
	fixtures := map[string][]byte{
		"ready":   readFixtureBytes(t, "api/sessions/evaluate-ready.json"),
		"pending": readFixtureBytes(t, "api/sessions/evaluate-pending.json"),
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(fixtures[strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, "/v1/sessions/"), "/evaluate")])
	}))
	defer server.Close()

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ready, err := client.Sessions.Evaluate(context.Background(), "ready", SessionEvaluateParams{})
	if err != nil {
		t.Fatalf("evaluate ready: %v", err)
	}
	if ready.Status != SessionEvaluationStatusReady || ready.SessionID != "sid_0123456789abcdefghjkmnpqrs" {
		t.Fatalf("unexpected ready evaluation %#v", ready)
	}
	if ready.ClientUserID == nil || *ready.ClientUserID != "user_123" ||
		ready.ClientApplicationID == nil || *ready.ClientApplicationID != "app_123" ||
		ready.ClientSessionID == nil || *ready.ClientSessionID != "sess_123" {
		t.Fatalf("unexpected client identifiers %#v", ready.Session)
	}
	decision := ready.Decision
	if decision == nil {
		t.Fatal("expected a decision on the ready evaluation")
	}
	if decision.EventID != "evt_23456789abcdefghjkmnpqrstv" || decision.Phase == nil || *decision.Phase != "behavioral" ||
		decision.IsProvisional || decision.EvaluatedAt != "2026-03-24T20:00:05.000Z" {
		t.Fatalf("unexpected decision %#v", decision)
	}
	if decision.Automation.Verdict != "bot" || decision.Automation.Score != 94 {
		t.Fatalf("unexpected automation score %#v", decision.Automation)
	}
	anomaly := decision.Anomaly
	if anomaly.Level != AnomalyLevelElevated || anomaly.Score != 71 ||
		anomaly.Device.Level != AnomalyLevelElevated || len(anomaly.Device.Reasons) != 1 ||
		anomaly.Device.Reasons[0] != (AnomalyReason{Key: "tampering", Label: "Browser or app surfaces were modified"}) ||
		anomaly.Network.Level != AnomalyLevelClean || anomaly.Network.Score != 4 || len(anomaly.Network.Reasons) != 0 {
		t.Fatalf("unexpected anomaly score %#v", anomaly)
	}
	if cluster := ready.DeviceCluster; cluster == nil || cluster.Object != "device_cluster" ||
		cluster.ID != "dcl_7cyvmdfjs3rzznf8m65v3bv51m" || cluster.Confidence != 88 ||
		cluster.MatchedBy == nil || *cluster.MatchedBy != DeviceClusterMatchedByFingerprint {
		t.Fatalf("unexpected device cluster %#v", ready.DeviceCluster)
	}
	if visitor := ready.VisitorFingerprint; visitor == nil || visitor.ID != "vid_456789abcdefghjkmnpqrstvwx" ||
		visitor.Resolution.Method == nil || *visitor.Resolution.Method != VisitorResolutionMethodContinuity {
		t.Fatalf("unexpected visitor fingerprint %#v", ready.VisitorFingerprint)
	}
	if ready.Attribution == nil || len(ready.Attribution.Labels) == 0 || ready.WebBotAuth == nil ||
		ready.WebBotAuth.Status == nil || *ready.WebBotAuth.Status != WebBotAuthStatusVerified {
		t.Fatalf("unexpected attribution or web bot auth %#v %#v", ready.Attribution, ready.WebBotAuth)
	}
	if len(ready.Highlights) == 0 || ready.Highlights[0].Key != "summary" || ready.Highlights[1].Detail == nil {
		t.Fatalf("unexpected highlights %#v", ready.Highlights)
	}
	if ready.RuntimeIntegrity == nil || ready.RuntimeIntegrity.Tampering != "high_risk" {
		t.Fatalf("unexpected runtime integrity %#v", ready.RuntimeIntegrity)
	}
	if ready.Network == nil || ready.Network.IPAddress == nil || *ready.Network.IPAddress != "203.0.113.9" || !ready.Network.Anonymity.VPN {
		t.Fatalf("unexpected network %#v", ready.Network)
	}
	if ready.ConnectionFingerprint == nil || ready.Request == nil || ready.Browser == nil || ready.Device == nil {
		t.Fatalf("expected connection fingerprint, request, browser and device on the ready evaluation")
	}
	if embed := ready.Embed; embed == nil || embed.FrameType == "" || embed.HostEnv == "" {
		t.Fatalf("unexpected embed %#v", ready.Embed)
	}
	if len(ready.SignalsFired) == 0 || ready.SignalsFired[0].Signal == "" {
		t.Fatalf("unexpected signals fired %#v", ready.SignalsFired)
	}

	pending, err := client.Sessions.Evaluate(context.Background(), "pending", SessionEvaluateParams{})
	if err != nil {
		t.Fatalf("evaluate pending: %v", err)
	}
	if pending.Status != SessionEvaluationStatusPending || pending.SessionID != "sid_0123456789abcdefghjkmnpqrs" {
		t.Fatalf("unexpected pending evaluation %#v", pending)
	}
	if pending.ClientUserID == nil || *pending.ClientUserID != "user_123" {
		t.Fatalf("pending evaluation should keep client identifiers, got %#v", pending.ClientUserID)
	}
	if pending.Decision != nil || pending.VisitorFingerprint != nil || pending.DeviceCluster != nil ||
		pending.Attribution != nil || pending.WebBotAuth != nil || pending.RuntimeIntegrity != nil ||
		pending.Network != nil || pending.ConnectionFingerprint != nil || pending.Request != nil ||
		pending.Browser != nil || pending.Device != nil || pending.Embed != nil {
		t.Fatalf("expected null decision fields on the pending evaluation, got %#v", pending)
	}
	if len(pending.Highlights) != 0 || len(pending.SignalsFired) != 0 {
		t.Fatalf("expected empty lists on the pending evaluation, got %#v %#v", pending.Highlights, pending.SignalsFired)
	}
}

func TestAnomalySideTreatsMissingReasonsAsEmpty(t *testing.T) {
	var side AnomalySide
	if err := json.Unmarshal([]byte(`{"level":"clean","score":0}`), &side); err != nil {
		t.Fatalf("decode anomaly side: %v", err)
	}
	if side.Level != AnomalyLevelClean || len(side.Reasons) != 0 {
		t.Fatalf("unexpected anomaly side %#v", side)
	}
}

func TestEvaluateHTTPTimeout(t *testing.T) {
	cases := []struct {
		name       string
		configured time.Duration
		timeoutMS  *int
		want       time.Duration
	}{
		{"default wait raises a short client timeout", 5 * time.Second, nil, 15 * time.Second},
		{"given wait raises a short client timeout", 5 * time.Second, ptr(15000), 25 * time.Second},
		{"zero wait still adds the margin", 1 * time.Second, ptr(0), 10 * time.Second},
		{"longer client timeout is kept", 30 * time.Second, ptr(15000), 30 * time.Second},
		{"equal timeout is kept", 15 * time.Second, nil, 15 * time.Second},
		{"no client timeout stays unlimited", 0, ptr(15000), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evaluateHTTPTimeout(tc.configured, tc.timeoutMS); got != tc.want {
				t.Fatalf("evaluateHTTPTimeout(%s, %v) = %s, want %s", tc.configured, tc.timeoutMS, got, tc.want)
			}
		})
	}
}

func TestSessionsEvaluateExtendsOnlyItsOwnHTTPTimeout(t *testing.T) {
	ready := readFixtureBytes(t, "api/sessions/evaluate-ready.json")
	detail := readFixtureBytes(t, "api/sessions/detail.json")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		time.Sleep(200 * time.Millisecond)
		writer.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(request.URL.Path, "/evaluate") {
			_, _ = writer.Write(ready)
			return
		}
		_, _ = writer.Write(detail)
	}))
	defer server.Close()

	client, err := NewClient(
		WithSecretKey("sk_live_test"),
		WithBaseURL(server.URL),
		WithHTTPClient(server.Client()),
		WithTimeout(50*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	evaluation, err := client.Sessions.Evaluate(context.Background(), "sid_0123456789abcdefghjkmnpqrs", SessionEvaluateParams{TimeoutMS: ptr(0)})
	if err != nil {
		t.Fatalf("evaluate should outlast the 50ms client timeout: %v", err)
	}
	if evaluation.Status != SessionEvaluationStatusReady {
		t.Fatalf("unexpected evaluation status %q", evaluation.Status)
	}
	if client.httpClient.Timeout != 50*time.Millisecond {
		t.Fatalf("evaluate changed the shared client timeout to %s", client.httpClient.Timeout)
	}
	if _, err := client.Sessions.Get(context.Background(), "sid_0123456789abcdefghjkmnpqrs"); err == nil {
		t.Fatal("expected Get to keep the 50ms client timeout")
	}
}

func TestSessionsEvaluateRateLimitedSurfacesAPIError(t *testing.T) {
	fixture := readFixtureBytes(t, "errors/rate-limited.json")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Retry-After", "1")
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = writer.Write(fixture)
	}))
	defer server.Close()

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	_, err = client.Sessions.Evaluate(context.Background(), "sid_0123456789abcdefghjkmnpqrs", SessionEvaluateParams{ClientUserID: "user_123"})
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected APIError, got %T (%v)", err, err)
	}
	if apiErr.Status != http.StatusTooManyRequests || apiErr.Code != "rate_limit.exceeded" ||
		apiErr.RequestID != "req_0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected api error %#v", apiErr)
	}
	if requests != 1 {
		t.Fatalf("evaluate should not retry, got %d requests", requests)
	}
}

// fixtureMap loads a JSON fixture as a generic map so a test can add keys to it.
func fixtureMap(t *testing.T, relativePath string) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(readFixtureBytes(t, relativePath), &value); err != nil {
		t.Fatalf("decode fixture %s: %v", relativePath, err)
	}
	return value
}

func automationScoreJSON() map[string]any {
	return map[string]any{"verdict": "bot", "score": 94}
}

func anomalyScoreJSON(withReasons bool) map[string]any {
	device := map[string]any{"level": "clean", "score": 3}
	network := map[string]any{"level": "elevated", "score": 71}
	if withReasons {
		device["reasons"] = []any{}
		network["reasons"] = []any{map[string]any{"key": "vpn", "label": "Routed through a VPN"}}
	}
	return map[string]any{"level": "elevated", "score": 71, "device": device, "network": network}
}

func setDecisionScores(decision any, automation any, anomaly any) {
	fields := decision.(map[string]any)
	fields["automation"] = automation
	fields["anomaly"] = anomaly
}

func assertAutomationScore(t *testing.T, where string, got *AutomationScore) {
	t.Helper()
	if got == nil || *got != (AutomationScore{Verdict: "bot", Score: 94}) {
		t.Fatalf("%s: unexpected automation %#v", where, got)
	}
}

func assertAnomalyScore(t *testing.T, where string, got *AnomalyScore, withReasons bool) {
	t.Helper()
	if got == nil || got.Level != AnomalyLevelElevated || got.Score != 71 ||
		got.Device.Level != AnomalyLevelClean || got.Device.Score != 3 ||
		got.Network.Level != AnomalyLevelElevated || got.Network.Score != 71 {
		t.Fatalf("%s: unexpected anomaly %#v", where, got)
	}
	if len(got.Device.Reasons) != 0 {
		t.Fatalf("%s: expected no device reasons, got %#v", where, got.Device.Reasons)
	}
	if !withReasons {
		if got.Network.Reasons != nil {
			t.Fatalf("%s: expected no network reasons, got %#v", where, got.Network.Reasons)
		}
		return
	}
	want := []AnomalyReason{{Key: "vpn", Label: "Routed through a VPN"}}
	if !reflect.DeepEqual(got.Network.Reasons, want) {
		t.Fatalf("%s: unexpected network reasons %#v", where, got.Network.Reasons)
	}
}

// serveDecisionFixtures serves the session detail, session list and
// fingerprint detail fixtures after edit has changed their decisions.
func serveDecisionFixtures(t *testing.T, edit func(detail, list, fingerprint map[string]any)) *Client {
	t.Helper()
	detail := fixtureMap(t, "api/sessions/detail.json")
	list := fixtureMap(t, "api/sessions/list.json")
	fingerprint := fixtureMap(t, "api/fingerprints/detail.json")
	edit(detail, list, fingerprint)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/sessions/sid_0123456789abcdefghjkmnpqrs":
			writeJSON(t, writer, http.StatusOK, detail)
		case "/v1/sessions":
			writeJSON(t, writer, http.StatusOK, list)
		case "/v1/fingerprints/vid_456789abcdefghjkmnpqrstvwx":
			writeJSON(t, writer, http.StatusOK, fingerprint)
		default:
			t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return client
}

type decisionSurfaces struct {
	detail      SessionDetail
	list        ListResult[SessionSummary]
	fingerprint VisitorFingerprintDetail
}

func fetchDecisionSurfaces(t *testing.T, client *Client) decisionSurfaces {
	t.Helper()
	ctx := context.Background()
	detail, err := client.Sessions.Get(ctx, "sid_0123456789abcdefghjkmnpqrs")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	list, err := client.Sessions.List(ctx, SessionListParams{})
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	fingerprint, err := client.Fingerprints.Get(ctx, "vid_456789abcdefghjkmnpqrstvwx")
	if err != nil {
		t.Fatalf("get fingerprint: %v", err)
	}
	if len(detail.PreviousDecisions) == 0 || len(list.Items) == 0 || len(fingerprint.Activity.Sessions) == 0 {
		t.Fatalf("fixtures should have a previous decision, a listed session and a fingerprint session")
	}
	return decisionSurfaces{detail: detail, list: list, fingerprint: fingerprint}
}

func TestDecisionScoresParseOnEverySurface(t *testing.T) {
	client := serveDecisionFixtures(t, func(detail, list, fingerprint map[string]any) {
		detailData := detail["data"].(map[string]any)
		setDecisionScores(detailData["decision"], automationScoreJSON(), anomalyScoreJSON(true))
		for _, previous := range detailData["previous_decisions"].([]any) {
			setDecisionScores(previous, automationScoreJSON(), anomalyScoreJSON(false))
		}
		for _, item := range list["data"].([]any) {
			setDecisionScores(item.(map[string]any)["latest_decision"], automationScoreJSON(), anomalyScoreJSON(false))
		}
		activity := fingerprint["data"].(map[string]any)["activity"].(map[string]any)
		for _, session := range activity["sessions"].([]any) {
			setDecisionScores(session.(map[string]any)["decision"], automationScoreJSON(), anomalyScoreJSON(false))
		}
	})
	surfaces := fetchDecisionSurfaces(t, client)

	assertAutomationScore(t, "session detail decision", surfaces.detail.Decision.Automation)
	assertAnomalyScore(t, "session detail decision", surfaces.detail.Decision.Anomaly, true)
	for _, previous := range surfaces.detail.PreviousDecisions {
		assertAutomationScore(t, "session detail previous decision", previous.Automation)
		assertAnomalyScore(t, "session detail previous decision", previous.Anomaly, false)
	}
	for _, item := range surfaces.list.Items {
		assertAutomationScore(t, "session list latest decision", item.LatestDecision.Automation)
		assertAnomalyScore(t, "session list latest decision", item.LatestDecision.Anomaly, false)
	}
	for _, session := range surfaces.fingerprint.Activity.Sessions {
		assertAutomationScore(t, "fingerprint activity decision", session.Decision.Automation)
		assertAnomalyScore(t, "fingerprint activity decision", session.Decision.Anomaly, false)
	}
}

func TestDecisionScoresAbsentOrNullAreNil(t *testing.T) {
	cases := map[string]func(detail, list, fingerprint map[string]any){
		// The shared fixtures predate the scores, so they carry neither key.
		"absent": func(detail, list, fingerprint map[string]any) {},
		"null": func(detail, list, fingerprint map[string]any) {
			detailData := detail["data"].(map[string]any)
			setDecisionScores(detailData["decision"], nil, nil)
			for _, previous := range detailData["previous_decisions"].([]any) {
				setDecisionScores(previous, nil, nil)
			}
			for _, item := range list["data"].([]any) {
				setDecisionScores(item.(map[string]any)["latest_decision"], nil, nil)
			}
			activity := fingerprint["data"].(map[string]any)["activity"].(map[string]any)
			for _, session := range activity["sessions"].([]any) {
				setDecisionScores(session.(map[string]any)["decision"], nil, nil)
			}
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			surfaces := fetchDecisionSurfaces(t, serveDecisionFixtures(t, edit))
			type scores struct {
				where      string
				automation *AutomationScore
				anomaly    *AnomalyScore
			}
			found := []scores{{"session detail decision", surfaces.detail.Decision.Automation, surfaces.detail.Decision.Anomaly}}
			for _, previous := range surfaces.detail.PreviousDecisions {
				found = append(found, scores{"session detail previous decision", previous.Automation, previous.Anomaly})
			}
			for _, item := range surfaces.list.Items {
				found = append(found, scores{"session list latest decision", item.LatestDecision.Automation, item.LatestDecision.Anomaly})
			}
			for _, session := range surfaces.fingerprint.Activity.Sessions {
				found = append(found, scores{"fingerprint activity decision", session.Decision.Automation, session.Decision.Anomaly})
			}
			for _, entry := range found {
				if entry.automation != nil || entry.anomaly != nil {
					t.Fatalf("%s: expected nil scores, got %#v %#v", entry.where, entry.automation, entry.anomaly)
				}
			}
			if !reflect.DeepEqual(surfaces.detail.Decision.RiskScore, ptr(94)) || !reflect.DeepEqual(surfaces.list.Items[0].LatestDecision.Verdict, ptr("human")) {
				t.Fatalf("existing decision fields changed: %#v %#v", surfaces.detail.Decision, surfaces.list.Items[0].LatestDecision)
			}
		})
	}
}

func TestSplitOnlyFixturesLeaveLegacyDecisionFieldsNil(t *testing.T) {
	detail := loadFixture[resourceEnvelope[SessionDetail]](t, "api/sessions/detail-split-only.json").Data
	decision := detail.Decision
	if decision.AutomationStatus != nil || decision.RiskScore != nil {
		t.Fatalf("split-only session decision should have no legacy fields, got %#v", decision)
	}
	if decision.Automation == nil || *decision.Automation != (AutomationScore{Verdict: "bot", Score: 94}) {
		t.Fatalf("unexpected session decision automation %#v", decision.Automation)
	}
	if decision.Anomaly == nil || decision.Anomaly.Level != AnomalyLevelElevated || decision.Anomaly.Score != 71 ||
		decision.Anomaly.Device.Score != 71 || decision.Anomaly.Network.Level != AnomalyLevelClean ||
		len(decision.Anomaly.Device.Reasons) != 1 || decision.Anomaly.Device.Reasons[0].Key != "tampering" {
		t.Fatalf("unexpected session decision anomaly %#v", decision.Anomaly)
	}
	if len(detail.PreviousDecisions) == 0 {
		t.Fatal("split-only detail fixture should have a previous decision")
	}
	for _, previous := range detail.PreviousDecisions {
		if previous.AutomationStatus != nil || previous.RiskScore != nil {
			t.Fatalf("split-only previous decision should have no legacy fields, got %#v", previous)
		}
		if previous.Automation == nil || previous.Anomaly == nil {
			t.Fatalf("split-only previous decision should carry both scores, got %#v", previous)
		}
	}
	if *detail.PreviousDecisions[0].Automation != (AutomationScore{Verdict: "inconclusive", Score: 41}) ||
		detail.PreviousDecisions[0].Anomaly.Level != AnomalyLevelNotice {
		t.Fatalf("unexpected previous decision scores %#v", detail.PreviousDecisions[0])
	}

	list := loadFixture[resourceListEnvelope[SessionSummary]](t, "api/sessions/list-split-only.json").Data
	if len(list) == 0 {
		t.Fatal("split-only list fixture should have a session")
	}
	for _, item := range list {
		latest := item.LatestDecision
		if latest.Verdict != nil || latest.RiskScore != nil || latest.Manipulation != nil {
			t.Fatalf("split-only latest decision should have no legacy fields, got %#v", latest)
		}
		if latest.Automation == nil || latest.Anomaly == nil {
			t.Fatalf("split-only latest decision should carry both scores, got %#v", latest)
		}
	}
	if *list[0].LatestDecision.Automation != (AutomationScore{Verdict: "human", Score: 9}) ||
		list[0].LatestDecision.Anomaly.Level != AnomalyLevelClean || list[0].LatestDecision.Anomaly.Network.Score != 2 {
		t.Fatalf("unexpected latest decision scores %#v", list[0].LatestDecision)
	}

	// The legacy fixtures still decode the legacy fields.
	legacyDetail := loadFixture[resourceEnvelope[SessionDetail]](t, "api/sessions/detail.json").Data
	if !reflect.DeepEqual(legacyDetail.Decision.AutomationStatus, ptr("automated")) || !reflect.DeepEqual(legacyDetail.Decision.RiskScore, ptr(94)) {
		t.Fatalf("unexpected legacy session decision %#v", legacyDetail.Decision)
	}
	if !reflect.DeepEqual(legacyDetail.PreviousDecisions[0].AutomationStatus, ptr("uncertain")) || !reflect.DeepEqual(legacyDetail.PreviousDecisions[0].RiskScore, ptr(41)) {
		t.Fatalf("unexpected legacy previous decision %#v", legacyDetail.PreviousDecisions[0])
	}
	legacyList := loadFixture[resourceListEnvelope[SessionSummary]](t, "api/sessions/list.json").Data
	if legacyList[0].LatestDecision.Verdict == nil || legacyList[0].LatestDecision.RiskScore == nil || legacyList[0].LatestDecision.Manipulation == nil {
		t.Fatalf("unexpected legacy latest decision %#v", legacyList[0].LatestDecision)
	}
}

func TestSplitOnlyDecisionsOnEverySurface(t *testing.T) {
	splitOnly := func(decision any, anomaly map[string]any) {
		fields := decision.(map[string]any)
		for _, key := range []string{"verdict", "risk_score", "manipulation", "automation_status"} {
			delete(fields, key)
		}
		setDecisionScores(fields, automationScoreJSON(), anomaly)
	}
	client := serveDecisionFixtures(t, func(detail, list, fingerprint map[string]any) {
		detailData := detail["data"].(map[string]any)
		splitOnly(detailData["decision"], anomalyScoreJSON(true))
		for _, previous := range detailData["previous_decisions"].([]any) {
			splitOnly(previous, anomalyScoreJSON(false))
		}
		for _, item := range list["data"].([]any) {
			splitOnly(item.(map[string]any)["latest_decision"], anomalyScoreJSON(false))
		}
		activity := fingerprint["data"].(map[string]any)["activity"].(map[string]any)
		for _, session := range activity["sessions"].([]any) {
			splitOnly(session.(map[string]any)["decision"], anomalyScoreJSON(false))
		}
	})
	surfaces := fetchDecisionSurfaces(t, client)

	sessionDecisions := append([]SessionDecision{surfaces.detail.Decision}, surfaces.detail.PreviousDecisions...)
	for _, decision := range sessionDecisions {
		if decision.AutomationStatus != nil || decision.RiskScore != nil {
			t.Fatalf("session decision should have no legacy fields, got %#v", decision)
		}
		assertAutomationScore(t, "session decision", decision.Automation)
	}
	assertAnomalyScore(t, "session detail decision", surfaces.detail.Decision.Anomaly, true)
	decisions := []Decision{}
	for _, item := range surfaces.list.Items {
		decisions = append(decisions, item.LatestDecision)
	}
	for _, session := range surfaces.fingerprint.Activity.Sessions {
		decisions = append(decisions, session.Decision)
	}
	for _, decision := range decisions {
		if decision.Verdict != nil || decision.RiskScore != nil || decision.Manipulation != nil {
			t.Fatalf("decision should have no legacy fields, got %#v", decision)
		}
		assertAutomationScore(t, "decision", decision.Automation)
		assertAnomalyScore(t, "decision", decision.Anomaly, false)
	}
}

func TestLegacyDecisionFieldsKeepZero(t *testing.T) {
	var decision Decision
	if err := json.Unmarshal([]byte(`{"event_id":"evt_1","verdict":"human","risk_score":0,"evaluated_at":"2026-03-24T20:00:00.000Z"}`), &decision); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	if !reflect.DeepEqual(decision.Verdict, ptr("human")) || !reflect.DeepEqual(decision.RiskScore, ptr(0)) {
		t.Fatalf("a risk score of 0 should decode as a pointer to 0, got %#v", decision)
	}
	encoded, err := json.Marshal(decision)
	if err != nil {
		t.Fatalf("encode decision: %v", err)
	}
	if !strings.Contains(string(encoded), `"risk_score":0`) || !strings.Contains(string(encoded), `"verdict":"human"`) {
		t.Fatalf("encoded decision lost the legacy fields: %s", encoded)
	}

	var sessionDecision SessionDecision
	if err := json.Unmarshal([]byte(`{"event_id":"evt_1","automation_status":"human","risk_score":0,"decision_status":"final","evaluated_at":"2026-03-24T20:00:00.000Z"}`), &sessionDecision); err != nil {
		t.Fatalf("decode session decision: %v", err)
	}
	if !reflect.DeepEqual(sessionDecision.AutomationStatus, ptr("human")) || !reflect.DeepEqual(sessionDecision.RiskScore, ptr(0)) {
		t.Fatalf("a risk score of 0 should decode as a pointer to 0, got %#v", sessionDecision)
	}

	// Absent legacy fields stay absent when a decision is encoded again.
	encoded, err = json.Marshal(Decision{EventID: "evt_1", EvaluatedAt: "2026-03-24T20:00:00.000Z"})
	if err != nil {
		t.Fatalf("encode decision: %v", err)
	}
	encodedSession, err := json.Marshal(SessionDecision{EventID: "evt_1", DecisionStatus: "final", EvaluatedAt: "2026-03-24T20:00:00.000Z"})
	if err != nil {
		t.Fatalf("encode session decision: %v", err)
	}
	for _, key := range []string{`"verdict"`, `"risk_score"`, `"manipulation"`, `"automation_status"`} {
		if strings.Contains(string(encoded), key) || strings.Contains(string(encodedSession), key) {
			t.Fatalf("nil legacy field %s should be omitted: %s %s", key, encoded, encodedSession)
		}
	}
}

func TestAPIErrorExposesRetryAfter(t *testing.T) {
	rateLimited := readFixtureBytes(t, "errors/rate-limited.json")
	cases := []struct {
		name        string
		retryAfter  string
		contentType string
		body        []byte
		wantCode    string
		want        *int
	}{
		{"429 with Retry-After 2", "2", "application/json", rateLimited, "rate_limit.exceeded", ptr(2)},
		{"429 with Retry-After 0", "0", "application/json", rateLimited, "rate_limit.exceeded", ptr(0)},
		{"429 without Retry-After", "", "application/json", rateLimited, "rate_limit.exceeded", nil},
		{"negative Retry-After", "-1", "application/json", rateLimited, "rate_limit.exceeded", nil},
		{"HTTP-date Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT", "application/json", rateLimited, "rate_limit.exceeded", nil},
		{"non-JSON 503 with Retry-After", "7", "text/plain", []byte("Service Unavailable"), "request.failed", ptr(7)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := http.StatusTooManyRequests
			if tc.wantCode == "request.failed" {
				status = http.StatusServiceUnavailable
			}
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", tc.contentType)
				if tc.retryAfter != "" {
					writer.Header().Set("Retry-After", tc.retryAfter)
				}
				writer.WriteHeader(status)
				_, _ = writer.Write(tc.body)
			}))
			defer server.Close()

			client, err := NewClient(WithSecretKey("sk_live_test"), WithBaseURL(server.URL), WithHTTPClient(server.Client()))
			if err != nil {
				t.Fatalf("new client: %v", err)
			}
			_, err = client.Sessions.Get(context.Background(), "sid_0123456789abcdefghjkmnpqrs")
			apiErr, ok := err.(*APIError)
			if !ok {
				t.Fatalf("expected APIError, got %T (%v)", err, err)
			}
			if apiErr.Status != status || apiErr.Code != tc.wantCode {
				t.Fatalf("unexpected api error %#v", apiErr)
			}
			if !reflect.DeepEqual(apiErr.RetryAfter, tc.want) {
				t.Fatalf("RetryAfter = %v, want %v", apiErr.RetryAfter, tc.want)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	cases := map[string]*int{
		"":                              nil,
		"2":                             ptr(2),
		" 30 ":                          ptr(30),
		"0":                             ptr(0),
		"+2":                            nil,
		"-1":                            nil,
		"1.5":                           nil,
		"abc":                           nil,
		"99999999999999999999999":       nil,
		"Wed, 21 Oct 2026 07:28:00 GMT": nil,
	}
	for value, want := range cases {
		if got := parseRetryAfter(value); !reflect.DeepEqual(got, want) {
			t.Fatalf("parseRetryAfter(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestMissingSessionData(t *testing.T) {
	for _, body := range []string{"", "null", "{}", "{\"data\":null}"} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer server.Close()
			client, err := NewClient(WithBaseURL(server.URL), WithSecretKey("test"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Sessions.Get(context.Background(), "sid_example"); err == nil {
				t.Fatal("missing data accepted")
			}
		})
	}
}
func TestNegativePageLimitIsSentForValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") != "-1" {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		w.WriteHeader(422)
	}))
	defer server.Close()
	client, err := NewClient(WithBaseURL(server.URL), WithSecretKey("test"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Sessions.List(context.Background(), SessionListParams{Limit: -1}); err == nil {
		t.Fatal("expected validation error")
	}
}
