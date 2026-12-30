package foil_test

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

func TestSecretKeyLimits(t *testing.T) {
	transport := new(recorder)
	client, err := foil.NewClient(foil.WithSecretKey("test-fixture"), foil.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	keys, ctx := client.Organizations.APIKeys, context.Background()
	ips, expiry := []string{"203.0.113.0/24"}, "2027-06-30T00:00:00Z"
	for _, tc := range []struct {
		name string
		call func() error
		want string
	}{
		{"create", func() error {
			_, err := keys.Create(ctx, "org", foil.CreateAPIKeyParams{Name: "Backend", AllowedIPs: ips, ExpiresAt: expiry})
			return err
		}, `{"allowed_ips":["203.0.113.0/24"],"expires_at":"2027-06-30T00:00:00Z","name":"Backend"}`},
		{"update", func() error {
			_, err := keys.Update(ctx, "org", "key", foil.UpdateAPIKeyParams{AllowedIPs: ips, ExpiresAt: expiry})
			return err
		}, `{"allowed_ips":["203.0.113.0/24"],"expires_at":"2027-06-30T00:00:00Z"}`},
		{"unchanged", func() error {
			_, err := keys.Update(ctx, "org", "key", foil.UpdateAPIKeyParams{Name: "edited"})
			return err
		}, `{"name":"edited"}`},
		{"clear IPs", func() error {
			_, err := keys.Update(ctx, "org", "key", foil.UpdateAPIKeyParams{AllowedIPs: []string{}})
			return err
		}, `{"allowed_ips":[]}`},
		{"clear expiry", func() error {
			_, err := keys.ClearExpiresAt(ctx, "org", "key")
			return err
		}, `{"expires_at":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport.body = nil
			if err := tc.call(); err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(transport.body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("want %s got %s", tc.want, got)
			}
		})
	}

	var key foil.APIKey
	if err := json.Unmarshal([]byte(`{"allowed_ips":["203.0.113.0/24"],"expires_at":"2027-06-30T00:00:00Z"}`), &key); err != nil {
		t.Fatal(err)
	}
	if len(key.AllowedIPs) != 1 || key.ExpiresAt == nil || *key.ExpiresAt != expiry {
		t.Errorf("read limits %v, %v", key.AllowedIPs, key.ExpiresAt)
	}
}
