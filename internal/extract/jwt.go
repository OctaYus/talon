package extract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// jwtRe matches a three-segment base64url JWT beginning with a JOSE header.
var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}`)

type jwtInfo struct {
	Alg     string
	Type    string
	Issuer  string
	Subject string
	Expired bool
	HasExp  bool
	Exp     time.Time
	Claims  string
}

func decodeJWT(token string) (*jwtInfo, bool) {
	parts := splitDots(token)
	if len(parts) != 3 {
		return nil, false
	}
	headerRaw, err := b64url(parts[0])
	if err != nil {
		return nil, false
	}
	var header map[string]any
	if json.Unmarshal(headerRaw, &header) != nil {
		return nil, false
	}
	payloadRaw, err := b64url(parts[1])
	if err != nil {
		return nil, false
	}
	var claims map[string]any
	if json.Unmarshal(payloadRaw, &claims) != nil {
		return nil, false
	}

	info := &jwtInfo{}
	info.Alg, _ = header["alg"].(string)
	info.Type, _ = header["typ"].(string)
	info.Issuer, _ = claims["iss"].(string)
	info.Subject, _ = claims["sub"].(string)

	if exp, ok := numClaim(claims["exp"]); ok {
		info.HasExp = true
		info.Exp = time.Unix(exp, 0).UTC()
		info.Expired = time.Now().After(info.Exp)
	}
	if b, err := json.Marshal(claims); err == nil {
		info.Claims = string(b)
	}
	if info.Alg == "" {
		return nil, false
	}
	return info, true
}

func numClaim(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func b64url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func splitDots(s string) []string {
	out := []string{}
	cur := ""
	for _, r := range s {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	out = append(out, cur)
	return out
}

func (j *jwtInfo) status() string {
	if !j.HasExp {
		return "no-exp"
	}
	if j.Expired {
		return fmt.Sprintf("expired %s", j.Exp.Format(time.RFC3339))
	}
	return fmt.Sprintf("live until %s", j.Exp.Format(time.RFC3339))
}
