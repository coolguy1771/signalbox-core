package consumerapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coolguy1771/signalbox-core/internal/httpapi"
)

const cursorLifetime = 24 * time.Hour

// cursors signs keyset positions. The signature also covers the filters, sort,
// tenant, caller and grants, so a cursor stops working when any of them changes.
type cursors struct{ key []byte }

type position struct {
	CreatedAt time.Time `json:"t"`
	ID        string    `json:"i"`
	Expires   int64     `json:"e"`
}

func (c *cursors) encode(p position, binding any) (string, error) {
	p.Expires = time.Now().Add(cursorLifetime).Unix()
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	mac, err := c.mac(body, binding)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(append(mac, body...)), nil
}

func (c *cursors) decode(s string, binding any) (*position, error) {
	invalid := &httpapi.Problem{Status: http.StatusBadRequest, Code: "INVALID_CURSOR", Detail: "Start again from the first page."}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) <= sha256.Size {
		return nil, invalid
	}
	mac, err := c.mac(raw[sha256.Size:], binding)
	if err != nil {
		return nil, err
	}
	var p position
	if !hmac.Equal(mac, raw[:sha256.Size]) || json.Unmarshal(raw[sha256.Size:], &p) != nil || time.Now().Unix() > p.Expires {
		return nil, invalid
	}
	return &p, nil
}

func (c *cursors) mac(body []byte, binding any) ([]byte, error) {
	b, err := json.Marshal(binding)
	if err != nil {
		return nil, err
	}
	context := sha256.Sum256(b)
	h := hmac.New(sha256.New, c.key)
	h.Write(context[:])
	h.Write(body)
	return h.Sum(nil), nil
}
