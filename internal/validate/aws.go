package validate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/octayus/talon/internal/model"
)

// validateAWS confirms an access key + secret pair via a read-only, benign
// sts:GetCallerIdentity call (SigV4-signed). No mutation, no data touched.
func validateAWS(ctx context.Context, hc *http.Client, accessKey, secret string) model.Validation {
	v := model.Validation{Validator: "aws"}
	const (
		service = "sts"
		region  = "us-east-1"
		host    = "sts.amazonaws.com"
	)
	body := "Action=GetCallerIdentity&Version=2011-06-15"
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadHash := sha256hex([]byte(body))
	canonicalHeaders := "content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:" + host + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "content-type;host;x-amz-date"
	canonicalRequest := strings.Join([]string{
		"POST", "/", "", canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")

	scope := strings.Join([]string{dateStamp, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, sha256hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authz := "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope +
		", SignedHeaders=" + signedHeaders + ", Signature=" + signature

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(body))
	if err != nil {
		v.Error = err.Error()
		return v
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", authz)

	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == 200 {
		v.Live = true
		if m := awsArnRe.FindStringSubmatch(string(raw)); m != nil {
			v.Identity = m[1]
		}
		v.Detail = "sts:GetCallerIdentity ok"
		return v
	}
	v.Detail = "sts rejected (HTTP " + resp.Status + ")"
	return v
}

var awsArnRe = regexp.MustCompile(`<Arn>([^<]+)</Arn>`)

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
