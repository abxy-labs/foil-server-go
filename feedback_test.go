package foil

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFeedbackRoutes(t *testing.T) {
	requests := []struct{ method, path, fixture string }{
		{"POST", "/v1/feedback", "item"},
		{"GET", "/v1/feedback?include_retracted=true", "items"},
		{"GET", "/v1/feedback/test%2Fid", "item"},
		{"DELETE", "/v1/feedback/test%2Fid", "item-retracted"},
		{"POST", "/v1/feedback/batches", "batch"},
		{"POST", "/v1/feedback/batches/test%2Fid/items", "batch"},
		{"GET", "/v1/feedback/batches?include_retracted=false&limit=1", "batches"},
		{"GET", "/v1/feedback/batches/test%2Fid", "batch"},
		{"DELETE", "/v1/feedback/batches/test%2Fid", "batch-retracted"},
	}
	count := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count >= len(requests) {
			t.Errorf("unexpected request %s", r.RequestURI)
			http.Error(w, "unexpected request", 400)
			return
		}
		expected := requests[count]
		count++
		if r.Method != expected.method || r.RequestURI != expected.path {
			t.Errorf("got %s %s; want %s %s", r.Method, r.RequestURI, expected.method, expected.path)
		}
		if r.Method == "POST" {
			var body map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			key := "items"
			if expected.fixture == "item" {
				key = "target"
			}
			if body[key] == nil {
				t.Errorf("missing %s in body %s", key, body)
			}
		}
		writeJSON(t, w, http.StatusOK, loadFixture[json.RawMessage](t, "api/feedback/"+expected.fixture+".json"))
	}))
	defer server.Close()
	client, err := NewClient(WithSecretKey("sk_test"), WithBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	api := client.Feedback
	item := FeedbackItemParams{Target: FeedbackTarget{SessionID: "s"}, Label: &FeedbackLabel{Name: "reviewed"}}
	if got, err := api.Create(ctx, item); err != nil || got.Object != "feedback" {
		t.Fatalf("create: %+v, %v", got, err)
	}
	if got, err := api.List(ctx, FeedbackListParams{IncludeRetracted: true}); err != nil || len(got.Items) != 1 {
		t.Fatalf("list: %+v, %v", got, err)
	}
	if _, err := api.Get(ctx, "test/id"); err != nil {
		t.Fatal(err)
	}
	if got, err := api.Retract(ctx, "test/id"); err != nil || got.RetractedAt == nil {
		t.Fatalf("retract: %+v, %v", got, err)
	}
	items := []FeedbackItemParams{item}
	if _, err := api.Batches.Create(ctx, CreateFeedbackBatchParams{Items: items}); err != nil {
		t.Fatal(err)
	}
	if _, err := api.Batches.Append(ctx, "test/id", AppendFeedbackParams{Items: items}); err != nil {
		t.Fatal(err)
	}
	if got, err := api.Batches.List(ctx, FeedbackBatchListParams{Limit: 1}); err != nil || len(got.Items) != 1 {
		t.Fatalf("list batches: %+v, %v", got, err)
	}
	if _, err := api.Batches.Get(ctx, "test/id"); err != nil {
		t.Fatal(err)
	}
	if got, err := api.Batches.Retract(ctx, "test/id"); err != nil || got.ActiveItemCount != 0 {
		t.Fatalf("retract batch: %+v, %v", got, err)
	}
	if count != len(requests) {
		t.Fatalf("got %d requests; want %d", count, len(requests))
	}
}
