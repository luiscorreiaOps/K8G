package cli

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/notify"
)

// A webhook URL can carry its secret in the path; a failed delivery must
// not copy it into the outbox or the log.
func TestOutboxDeliveryErrorNeverStoresTheDestinationURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens: connection refused
	secretURL := "http://" + addr + "/services/T000/B000/s3cr3t-path-token"

	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.EnqueueNotification(context.Background(), "webhook", "inc-1", "incident", []byte(`{"id":"inc-1"}`), now); err != nil {
		t.Fatal(err)
	}
	send := outboxSender(&notify.Webhook{URL: secretURL}, nil, nil, nil, nil, nil)
	d := &incidentstore.OutboxDrainer{Store: store, MaxAttempts: 3}
	res, err := d.Drain(context.Background(), now, send)
	if err != nil {
		t.Fatal(err)
	}
	if res.Destinations[0].Err == nil {
		t.Fatal("delivery to a closed port must fail")
	}
	rows, err := store.ListOutbox(context.Background(), incidentstore.OutboxFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{rows[0].LastError, res.Destinations[0].Err.Error()} {
		if strings.Contains(text, "s3cr3t") || strings.Contains(text, "/services/") {
			t.Fatalf("delivery error leaks the destination URL: %q", text)
		}
	}
	if rows[0].LastError != "connection refused" {
		t.Fatalf("last error = %q, want a short reason", rows[0].LastError)
	}
}

func TestDeliveryReasonNamesTimeoutsWithoutDetail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	<-ctx.Done()
	if got := deliveryReason(ctx.Err()); got != "timed out" {
		t.Fatalf("deliveryReason(deadline) = %q", got)
	}
}
