package foil

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

type FeedbackTarget struct {
	SessionID       string             `json:"session_id,omitempty"`
	ClientSessionID string             `json:"client_session_id,omitempty"`
	ClientUserID    string             `json:"client_user_id,omitempty"`
	VisitorID       string             `json:"visitor_id,omitempty"`
	EventID         string             `json:"event_id,omitempty"`
	OccurredAt      string             `json:"occurred_at,omitempty"`
	TimeRange       *FeedbackTimeRange `json:"time_range,omitempty"`
}

type FeedbackTimeRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type FeedbackLabel struct {
	Name     string         `json:"name"`
	Polarity string         `json:"polarity,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type FeedbackDetection struct {
	Area          string `json:"area"`
	Assessment    string `json:"assessment"`
	Expected      string `json:"expected,omitempty"`
	SuspectedTool string `json:"suspected_tool,omitempty"`
}

type FeedbackSource struct {
	Type   string `json:"type"`
	System string `json:"system,omitempty"`
}

type FeedbackDefaults struct {
	Label             *FeedbackLabel     `json:"label,omitempty"`
	DetectionFeedback *FeedbackDetection `json:"detection_feedback,omitempty"`
	Confidence        string             `json:"confidence,omitempty"`
	Source            *FeedbackSource    `json:"source,omitempty"`
}

type FeedbackItemParams struct {
	Target            FeedbackTarget     `json:"target"`
	Label             *FeedbackLabel     `json:"label,omitempty"`
	DetectionFeedback *FeedbackDetection `json:"detection_feedback,omitempty"`
	Confidence        string             `json:"confidence,omitempty"`
	Source            *FeedbackSource    `json:"source,omitempty"`
	ExternalID        string             `json:"external_id,omitempty"`
	Note              string             `json:"note,omitempty"`
}

type CreateFeedbackBatchParams struct {
	Title      string               `json:"title,omitempty"`
	Note       string               `json:"note,omitempty"`
	ExternalID string               `json:"external_id,omitempty"`
	Defaults   *FeedbackDefaults    `json:"defaults,omitempty"`
	Items      []FeedbackItemParams `json:"items"`
}

type AppendFeedbackParams struct {
	Items []FeedbackItemParams `json:"items"`
}

type Feedback struct {
	FeedbackItemParams
	Object      string  `json:"object"`
	ID          string  `json:"id"`
	BatchID     *string `json:"batch_id"`
	Channel     string  `json:"channel"`
	CreatedAt   string  `json:"created_at"`
	RetractedAt *string `json:"retracted_at"`
}

type FeedbackBatch struct {
	Object          string  `json:"object"`
	ID              string  `json:"id"`
	Title           *string `json:"title"`
	Note            *string `json:"note"`
	ExternalID      *string `json:"external_id"`
	Channel         string  `json:"channel"`
	ItemCount       int     `json:"item_count"`
	ActiveItemCount int     `json:"active_item_count"`
	CreatedAt       string  `json:"created_at"`
	RetractedAt     *string `json:"retracted_at"`
}

type FeedbackService struct {
	client  *Client
	Batches *FeedbackBatchesService
}

type FeedbackBatchesService struct {
	client *Client
}

type FeedbackListParams struct {
	SessionID        string
	ClientSessionID  string
	ClientUserID     string
	VisitorID        string
	BatchID          string
	Label            string
	Area             string
	Assessment       string
	Since            string
	Until            string
	Cursor           string
	Limit            int
	IncludeRetracted bool
}

func (s *FeedbackService) List(ctx context.Context, params FeedbackListParams) (ListResult[Feedback], error) {
	var envelope resourceListEnvelope[Feedback]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/feedback", map[string]string{
		"session_id":        params.SessionID,
		"client_session_id": params.ClientSessionID,
		"client_user_id":    params.ClientUserID,
		"visitor_id":        params.VisitorID,
		"batch_id":          params.BatchID,
		"label":             params.Label,
		"area":              params.Area,
		"assessment":        params.Assessment,
		"since":             params.Since,
		"until":             params.Until,
		"cursor":            params.Cursor,
		"limit":             intToString(params.Limit),
		"include_retracted": strconv.FormatBool(params.IncludeRetracted),
	}, nil, &envelope)
	if err != nil {
		return ListResult[Feedback]{}, err
	}
	return normalizeList(envelope), nil
}

func (s *FeedbackService) Create(ctx context.Context, params FeedbackItemParams) (Feedback, error) {
	var envelope resourceEnvelope[Feedback]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/feedback", nil, params, &envelope)
	return envelope.Data, err
}

func (s *FeedbackService) Get(ctx context.Context, id string) (Feedback, error) {
	var envelope resourceEnvelope[Feedback]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/feedback"+"/"+url.PathEscape(id), nil, nil, &envelope)
	return envelope.Data, err
}

func (s *FeedbackService) Retract(ctx context.Context, id string) (Feedback, error) {
	var envelope resourceEnvelope[Feedback]
	err := s.client.doJSON(ctx, http.MethodDelete, "/v1/feedback"+"/"+url.PathEscape(id), nil, nil, &envelope)
	return envelope.Data, err
}

type FeedbackBatchListParams struct {
	Since            string
	Until            string
	Cursor           string
	Limit            int
	IncludeRetracted bool
}

func (s *FeedbackBatchesService) List(ctx context.Context, params FeedbackBatchListParams) (ListResult[FeedbackBatch], error) {
	var envelope resourceListEnvelope[FeedbackBatch]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/feedback/batches", map[string]string{
		"since":             params.Since,
		"until":             params.Until,
		"cursor":            params.Cursor,
		"limit":             intToString(params.Limit),
		"include_retracted": strconv.FormatBool(params.IncludeRetracted),
	}, nil, &envelope)
	if err != nil {
		return ListResult[FeedbackBatch]{}, err
	}
	return normalizeList(envelope), nil
}

func (s *FeedbackBatchesService) Create(ctx context.Context, params CreateFeedbackBatchParams) (FeedbackBatch, error) {
	var envelope resourceEnvelope[FeedbackBatch]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/feedback/batches", nil, params, &envelope)
	return envelope.Data, err
}

func (s *FeedbackBatchesService) Get(ctx context.Context, id string) (FeedbackBatch, error) {
	var envelope resourceEnvelope[FeedbackBatch]
	err := s.client.doJSON(ctx, http.MethodGet, "/v1/feedback/batches"+"/"+url.PathEscape(id), nil, nil, &envelope)
	return envelope.Data, err
}

func (s *FeedbackBatchesService) Retract(ctx context.Context, id string) (FeedbackBatch, error) {
	var envelope resourceEnvelope[FeedbackBatch]
	err := s.client.doJSON(ctx, http.MethodDelete, "/v1/feedback/batches"+"/"+url.PathEscape(id), nil, nil, &envelope)
	return envelope.Data, err
}

func (s *FeedbackBatchesService) Append(ctx context.Context, id string, params AppendFeedbackParams) (FeedbackBatch, error) {
	var envelope resourceEnvelope[FeedbackBatch]
	err := s.client.doJSON(ctx, http.MethodPost, "/v1/feedback/batches"+"/"+url.PathEscape(id)+"/items", nil, params, &envelope)
	return envelope.Data, err
}
