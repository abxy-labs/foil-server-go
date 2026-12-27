package audit_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	foil "github.com/abxy-labs/foil-server-go"
)

type recorder struct{ body map[string]json.RawMessage }

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	if err := json.NewDecoder(req.Body).Decode(&r.body); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":{}}`))}, nil
}

func TestOriginsPatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		origins []string
		want    string
	}{
		{"unchanged", nil, ""},
		{"replace", []string{"https://example.com"}, `["https://example.com"]`},
		{"clear", []string{}, "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := new(recorder)
			client, err := foil.NewClient(foil.WithSecretKey("test-fixture"), foil.WithHTTPClient(&http.Client{Transport: transport}))
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Organizations.APIKeys.Update(context.Background(), "org", "key", foil.UpdateAPIKeyParams{Name: "edited", AllowedOrigins: tc.origins})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(transport.body["allowed_origins"]); got != tc.want {
				t.Errorf("want %q got %q, PATCH body %s", tc.want, got, transport.body)
			}
		})
	}
}

func TestNativeTarget(t *testing.T) {
	var key foil.APIKey
	if err := json.Unmarshal([]byte(`{"type":"publishable","client_target":"native-ios"}`), &key); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(out, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["type"] != "publishable" || fields["client_target"] != "native-ios" {
		t.Errorf("round trip kept type %v, client_target %v", fields["type"], fields["client_target"])
	}
}
