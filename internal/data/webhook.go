package data

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mengbin92/user-center/internal/biz"
)

type webhookSender struct{ client *http.Client }

func NewWebhookSender() biz.WebhookSender {
	return &webhookSender{client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (*webhookSender) Configured() bool {
	return len(strings.TrimSpace(os.Getenv("OUTBOX_SIGNING_SECRET"))) >= 32
}

func (w *webhookSender) Send(ctx context.Context, endpoint, eventType string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-UserCenter-Event", eventType)
	secret := os.Getenv("OUTBOX_SIGNING_SECRET")
	if len(strings.TrimSpace(secret)) < 32 {
		return errors.New("outbox signing secret must be at least 32 bytes")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	req.Header.Set("X-UserCenter-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := w.client.Do(req)
	if err != nil {
		return errors.New("webhook connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}
