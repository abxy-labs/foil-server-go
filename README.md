# Foil Go Library

![Preview](https://img.shields.io/badge/status-preview-111827)
![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-0f766e.svg)

The Foil Go library provides convenient access to the Foil API from Go services and applications. It includes a context-aware client for Sessions, visitor fingerprints, Organizations, Organization API key management, webhook endpoints, and sealed token verification.

The library also provides:

- a fast configuration path using `FOIL_SECRET_KEY`
- iterator-style helpers for cursor-based pagination
- structured API errors and built-in sealed token verification
- webhook endpoint management, test sends, event delivery history, and webhook signature verification

## Documentation

See the [Foil docs](https://usefoil.com/docs) and [API reference](https://usefoil.com/docs/api-reference/introduction).

## Installation

You don't need this source code unless you want to modify the module. If you just want to use it, run:

```bash
go get github.com/abxy-labs/foil-server-go
```

## Requirements

- Go 1.22+

## Usage

Use `FOIL_SECRET_KEY` or `WithSecretKey(...)`:

```go
package main

import (
  "context"
  "log"

  foil "github.com/abxy-labs/foil-server-go"
)

func main() {
  client, err := foil.NewClient(foil.WithSecretKey("sk_live_..."))
  if err != nil {
    log.Fatal(err)
  }

  page, err := client.Sessions.List(context.Background(), foil.SessionListParams{
    Verdict:             "bot",
    Limit:               25,
    ClientUserID:        "user_123", // optional exact-match filters
    ClientApplicationID: "app_123",
    ClientSessionID:     "sess_123",
  })
  if err != nil {
    log.Fatal(err)
  }

  session, err := client.Sessions.Get(context.Background(), "sid_0123456789abcdefghjkmnpqrs")
  if err != nil {
    log.Fatal(err)
  }

  if _, err := client.Sessions.AttachClientUser(context.Background(), session.ID, "user_123"); err != nil {
    log.Fatal(err)
  }
  if _, err := client.Sessions.ClearClientUser(context.Background(), session.ID); err != nil {
    log.Fatal(err)
  }
  if _, err := client.Sessions.AttachClientApplication(context.Background(), session.ID, "app_123"); err != nil {
    log.Fatal(err)
  }
  if _, err := client.Sessions.ClearClientApplication(context.Background(), session.ID); err != nil {
    log.Fatal(err)
  }
  if _, err := client.Sessions.AttachClientSession(context.Background(), session.ID, "sess_123"); err != nil {
    log.Fatal(err)
  }
  if _, err := client.Sessions.ClearClientSession(context.Background(), session.ID); err != nil {
    log.Fatal(err)
  }

  log.Println(page.Items[0].ID, session.Highlights[0].Summary)
  if automation := session.Decision.Automation; automation != nil {
    log.Println(automation.Verdict, automation.Score)
  }
}
```

### Evaluate a session

Call `Sessions.Evaluate` from your server after the page or app sends you the Foil session ID. The API waits up to `TimeoutMS` milliseconds (default 5000, at most 15000) for the decision. Set `WaitFor` to `foil.SessionEvaluateWaitForFingerprint` to return as soon as the visitor fingerprint is known instead of waiting for the decision. Client identifiers you pass are saved before the wait starts.

```go
timeoutMS := 5000
evaluation, err := client.Sessions.Evaluate(context.Background(), "sid_0123456789abcdefghjkmnpqrs", foil.SessionEvaluateParams{
  WaitFor:      foil.SessionEvaluateWaitForVerdict,
  TimeoutMS:    &timeoutMS,
  ClientUserID: "user_123",
})
if err != nil {
  log.Fatal(err)
}

if evaluation.Status == foil.SessionEvaluationStatusPending {
  // The wait ended before the decision was ready. Call Evaluate again to keep waiting.
  return
}

log.Println(evaluation.Decision.Automation.Verdict, evaluation.Decision.Anomaly.Level)
```

When `Status` is `"pending"`, `Decision` and the other fields that need a decision are `nil`. A ready fingerprint response also has a nil `Decision` when the session has no decision yet. Check `Decision` before reading its scores. The library extends the HTTP timeout for this call to at least `TimeoutMS` plus 10 seconds, so a shorter `WithTimeout` does not end the request before the API answers. `Evaluate` does not retry. A `429` or `503` returns a `*foil.APIError` with that `Status` and, when the API sends one, a `RetryAfter` in seconds.

### Sealed token verification

```go
result := foil.SafeVerifyFoilToken(sealedToken, "sk_live_...")
if !result.OK {
  log.Fatal(result.Error)
}

if automation := result.Data.Decision.Automation; automation != nil {
  log.Println(automation.Verdict, automation.Score)
}
if anomaly := result.Data.Decision.Anomaly; anomaly != nil {
  log.Println(anomaly.Level, anomaly.Device.Level, anomaly.Network.Level)
}
```

Every decision carries two scores. `Automation` says whether a person or automation drove the session, with a `Verdict` of `"human"`, `"bot"` or `"inconclusive"` and a `Score` from 0 to 100. `Anomaly` says how unusual the device and network look, with a `Level` of `"clean"`, `"notice"`, `"elevated"` or `"high_risk"`, a `Score`, and a `Device` and `Network` side. You find them on the sealed token's `Decision`, a session's `Decision` and `PreviousDecisions`, a listed session's `LatestDecision`, and the decisions in a fingerprint's `Activity.Sessions`. Each is `nil` when Foil has no score for that decision. The anomaly sides carry `Reasons` only on a session's current `Decision`. The `Verdict` filter in `SessionListParams` matches the automation verdict.

### Pagination

```go
err := client.Sessions.Iter(context.Background(), foil.SessionListParams{Search: "signup"}, func(session foil.SessionSummary) error {
  if automation := session.LatestDecision.Automation; automation != nil {
    log.Println(session.ID, automation.Verdict)
  }
  return nil
})
if err != nil {
  log.Fatal(err)
}
```

### Visitor fingerprints

```go
fingerprint, err := client.Fingerprints.Get(context.Background(), "vid_0123456789abcdefghjkmnpqrs")
if err != nil {
  log.Fatal(err)
}

log.Println(fingerprint.ID)
```

### Organizations

```go
organization, err := client.Organizations.Get(context.Background(), "org_0123456789abcdefghjkmnpqrs")
if err != nil {
  log.Fatal(err)
}

updated, err := client.Organizations.Update(context.Background(), "org_0123456789abcdefghjkmnpqrs", foil.UpdateOrganizationParams{
  Name: "New Name",
})
if err != nil {
  log.Fatal(err)
}

_, _ = organization, updated
```

### Organization API keys

```go
created, err := client.Organizations.APIKeys.Create(
  context.Background(),
  "org_0123456789abcdefghjkmnpqrs",
  foil.CreateAPIKeyParams{
    Name:        "Production",
    Type:        "secret",
    Environment: "live",
    Scopes:      []string{"sessions:list", "sessions:read"},
    AllowedIPs:  []string{"203.0.113.0/24"},
    ExpiresAt:   "2027-06-30T00:00:00Z",
  },
)
if err != nil {
  log.Fatal(err)
}

// Remove the limits: the key works from any address and doesn't expire.
_, err = client.Organizations.APIKeys.Update(context.Background(), "org_0123456789abcdefghjkmnpqrs", created.ID, foil.UpdateAPIKeyParams{
  AllowedIPs: []string{},
})
if err != nil {
  log.Fatal(err)
}
_, err = client.Organizations.APIKeys.ClearExpiresAt(context.Background(), "org_0123456789abcdefghjkmnpqrs", created.ID)
if err != nil {
  log.Fatal(err)
}

_, err = client.Organizations.APIKeys.Revoke(context.Background(), "org_0123456789abcdefghjkmnpqrs", created.ID)
if err != nil {
  log.Fatal(err)
}
```

### Webhooks

```go
endpoint, err := client.Webhooks.CreateEndpoint(context.Background(), "org_0123456789abcdefghjkmnpqrs", foil.CreateWebhookEndpointParams{
  Name:       "Production alerts",
  URL:        "https://example.com/foil/webhook",
  EventTypes: []string{"session.result.persisted"},
})
if err != nil {
  log.Fatal(err)
}

events, err := client.Webhooks.ListEvents(context.Background(), "org_0123456789abcdefghjkmnpqrs", foil.EventListParams{
  EndpointID: endpoint.ID,
  Type:       "session.result.persisted",
})
if err != nil {
  log.Fatal(err)
}

log.Println(events.Items[0].WebhookDeliveries[0].Status)
```

#### Verifying webhook deliveries

Every webhook delivery is signed with your endpoint's signing secret. Verify the `X-Foil-Timestamp` and `X-Foil-Signature` headers against the raw request body before trusting the payload:

```go
rawBody, err := io.ReadAll(request.Body)
if err != nil {
  log.Fatal(err)
}

input := foil.VerifyWebhookSignatureInput{
  Secret:    os.Getenv("FOIL_WEBHOOK_SECRET"),
  Timestamp: request.Header.Get("X-Foil-Timestamp"),
  RawBody:   string(rawBody),
  Signature: request.Header.Get("X-Foil-Signature"),
}

if !foil.VerifyWebhookSignature(input) {
  http.Error(writer, "invalid signature", http.StatusUnauthorized)
  return
}

// Verify and parse in one step.
envelope, data, err := foil.VerifyAndParseWebhookEvent(input)
if err != nil {
  log.Fatal(err)
}

if envelope.Type == "session.result.persisted" {
  log.Println(data)
}

// Parse a payload you have already verified.
envelope, data, err = foil.ParseWebhookEvent(rawBody)
```

Signatures older than five minutes are rejected by default. Set `MaxAgeSeconds` to change the tolerance.

### Error handling

```go
_, err := client.Sessions.List(context.Background(), foil.SessionListParams{Limit: 999})
if apiErr, ok := err.(*foil.APIError); ok {
  log.Println(apiErr.Status, apiErr.Code, apiErr.Message)
  if apiErr.RetryAfter != nil {
    log.Printf("retry in %d seconds", *apiErr.RetryAfter)
  }
}
```

`RetryAfter` holds the `Retry-After` header in seconds, usually on a `429` or `503`. It is `nil` when the response has no such header or its value is not a whole number of seconds.

## Support

If you need help integrating Foil, start with [usefoil.com/docs](https://usefoil.com/docs).

### Feedback

Use a secret key with `feedback:write` to submit and retract feedback or `feedback:read` to list and retrieve it.

```go
feedback, err := client.Feedback.Create(ctx, foil.FeedbackItemParams{
    Target: foil.FeedbackTarget{SessionID: sessionID},
    Label: &foil.FeedbackLabel{Name: "reviewed"},
    ExternalID: "review-42",
})
if err != nil { return err }
_, err = client.Feedback.Retract(ctx, feedback.ID)
return err
```

Use `client.Feedback.Batches` to create, append to, list, get, or retract a batch. Each create or append accepts up to 10,000 items and 4 MiB. Supply an external ID per item when an append may be retried.
