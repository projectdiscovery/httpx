package authx

import (
	"net/http"
	"net/url"

	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
)

var (
	_ AuthStrategy = &QueryAuthStrategy{}
)

// QueryAuthStrategy is a strategy for query auth
type QueryAuthStrategy struct {
	Data *Secret
}

// NewQueryAuthStrategy creates a new query auth strategy
func NewQueryAuthStrategy(data *Secret) *QueryAuthStrategy {
	return &QueryAuthStrategy{Data: data}
}

// Apply applies the query auth strategy to the request
func (s *QueryAuthStrategy) Apply(req *http.Request) {
	q := urlutil.NewOrderedParams()
	q.Decode(req.URL.RawQuery)
	existing := make(map[string]struct{})
	q.Iterate(func(key string, _ []string) bool {
		existing[decodeKey(key)] = struct{}{}
		return true
	})
	for _, p := range s.Data.Params {
		if _, ok := existing[decodeKey(p.Key)]; ok {
			continue
		}
		q.Add(p.Key, p.Value)
	}
	req.URL.RawQuery = q.Encode()
}

// ApplyOnRR applies the query auth strategy to the retryable request
func (s *QueryAuthStrategy) ApplyOnRR(req *retryablehttp.Request) {
	q := urlutil.NewOrderedParams()
	q.Decode(req.Request.URL.RawQuery)
	replaceParams(q, s.Data.Params)
	req.Request.URL.RawQuery = q.Encode()
	// req.String(), which the raw client sends in unsafe mode, is built from
	// the urlutil URL, so the params have to land there too
	if req.URL != nil && req.Params != nil {
		replaceParams(req.Params, s.Data.Params)
	}
}

// replaceParams adds params to q after removing the values q already has for
// their keys, so that a server reading the first value gets the secret. Keys
// are compared in decoded form.
func replaceParams(q *urlutil.OrderedParams, params []KV) {
	secretKeys := make(map[string]struct{}, len(params))
	for _, p := range params {
		secretKeys[decodeKey(p.Key)] = struct{}{}
	}
	var stale []string
	q.Iterate(func(key string, _ []string) bool {
		if _, ok := secretKeys[decodeKey(key)]; ok {
			stale = append(stale, key)
		}
		return true
	})
	for _, key := range stale {
		q.Del(key)
	}
	for _, p := range params {
		q.Add(p.Key, p.Value)
	}
}

func decodeKey(key string) string {
	if decoded, err := url.QueryUnescape(key); err == nil {
		return decoded
	}
	return key
}

// Remove is a no-op for query auth on redirect requests to preserve
// query parameters explicitly supplied by the redirect destination URL.
func (s *QueryAuthStrategy) Remove(req *http.Request) {}

// RemoveOnRR is a no-op for query auth on redirect requests.
func (s *QueryAuthStrategy) RemoveOnRR(req *retryablehttp.Request) {}
