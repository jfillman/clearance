package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// RecordHeader is the response header an allowed call carries: the decision's id, which finds its evidence record.
const RecordHeader = "clearance-record"

// Decider is what the adapter asks. *Core is one; a test has its own.
type Decider interface {
	Evaluate(ctx context.Context, ev Evaluation) (*Answer, error)
}

// Server is the ext_authz Authorization service.
type Server struct {
	authv3.UnimplementedAuthorizationServer
	Core     Decider
	Settings Settings
	Timeout  time.Duration
	Log      *slog.Logger
}

// Check decides one request. It returns no error: whatever goes wrong is a PERMISSION_DENIED (ADR 0009 decision 8,
// ADR 0006), so a gateway's own failure mode never decides.
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	ev := Map(req, gatewayIdentity(ctx), s.Settings)
	ans, err := s.Core.Evaluate(ctx, ev)
	if err != nil {
		s.Log.WarnContext(ctx, "denied: no decision from the core", "error", err.Error(), "action", ev.Action.Name)
		return deny(&Answer{}, "core-unavailable", "the decision service could not be reached, so the call is denied",
			"Check that clearance-extauthz can reach the core and that its workload token is accepted."), nil
	}
	if ev.notUTF8 {
		return deny(ans, "body-not-utf8", "the request body is not valid UTF-8, so it was not read and the call is denied",
			"Send the body as UTF-8 JSON."), nil
	}
	if ans.Decision {
		return allow(*ans.DecisionID), nil
	}
	return deny(ans, ans.Context.Reason, ans.Context.Message, ans.Context.Hint), nil
}

func allow(decisionID string) *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{
			ResponseHeadersToAdd: []*corev3.HeaderValueOption{{
				Header:       &corev3.HeaderValue{Key: RecordHeader, Value: decisionID},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}},
		}},
	}
}

// denyBody is what a denied caller reads: the rule that refused and the hint to fix it.
type denyBody struct {
	Decision   bool   `json:"decision"`
	Reason     string `json:"reason,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Message    string `json:"message,omitempty"`
	Hint       string `json:"hint,omitempty"`
	DecisionID string `json:"decision_id,omitempty"`
}

func deny(a *Answer, reason, message, hint string) *authv3.CheckResponse {
	b := denyBody{Reason: reason, Rule: a.Context.Rule, Message: message, Hint: hint}
	if a.DecisionID != nil {
		b.DecisionID = *a.DecisionID
	}
	body, _ := json.Marshal(b)
	d := &authv3.DeniedHttpResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
		Body:   string(body),
		Headers: []*corev3.HeaderValueOption{{
			Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"},
		}},
	}
	if b.DecisionID != "" {
		d.Headers = append(d.Headers, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: RecordHeader, Value: b.DecisionID}})
	}
	return &authv3.CheckResponse{
		Status:       &status.Status{Code: int32(codes.PermissionDenied), Message: reason},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: d},
	}
}

// gatewayIdentity is the calling gateway's certificate identity, when it connected over mTLS: the first URI SAN, else
// the common name. The core records it as claimed.
func gatewayIdentity(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return ""
	}
	return certIdentity(info.State)
}

func certIdentity(st tls.ConnectionState) string {
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	c := st.PeerCertificates[0]
	if len(c.URIs) > 0 {
		return c.URIs[0].String()
	}
	return c.Subject.CommonName
}
