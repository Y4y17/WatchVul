package ctrl

import (
	"context"
	"testing"
	"time"

	"github.com/kataras/golog"
)

func TestReloadConfigSwapsRuntime(t *testing.T) {
	old := &WatchVulnAppConfig{
		Interval:       "30m",
		IntervalParsed: 30 * time.Minute,
		Sources:        []string{"avd"},
		Version:        "v-test",
		Pusher: []map[string]string{
			{"type": "webhook", "url": "http://127.0.0.1/old"},
		},
	}
	old.Init()
	app := &WatchVulnApp{
		runtime: appRuntime{
			config: old,
		},
		reloadCh: make(chan struct{}, 1),
		log:      golog.Child("[reload-test]"),
	}

	next := &WatchVulnAppConfig{
		Interval:       "5m",
		IntervalParsed: 5 * time.Minute,
		Sources:        []string{"nvd", "kev"},
		Pusher: []map[string]string{
			{"type": "webhook", "url": "http://127.0.0.1/new"},
		},
	}
	if err := app.ReloadConfig(context.Background(), next); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if got := app.cfg().Interval; got != "5m" {
		t.Fatalf("interval not reloaded: %s", got)
	}
	if got := len(app.grabbersSnapshot()); got != 2 {
		t.Fatalf("grabbers not reloaded: %d", got)
	}
	if got := app.cfg().Version; got != "v-test" {
		t.Fatalf("version should be preserved, got %s", got)
	}
	select {
	case <-app.reloadCh:
	default:
		t.Fatal("reload signal not emitted")
	}
}

func TestReloadConfigKeepsOldRuntimeOnError(t *testing.T) {
	old := &WatchVulnAppConfig{
		Interval:       "30m",
		IntervalParsed: 30 * time.Minute,
		Sources:        []string{"avd"},
		Version:        "v-test",
		Pusher: []map[string]string{
			{"type": "webhook", "url": "http://127.0.0.1/old"},
		},
	}
	old.Init()
	app := &WatchVulnApp{
		runtime:  appRuntime{config: old},
		reloadCh: make(chan struct{}, 1),
		log:      golog.Child("[reload-test]"),
	}

	bad := &WatchVulnAppConfig{
		Interval:       "5m",
		IntervalParsed: 5 * time.Minute,
		Sources:        []string{"nvd"},
		Pusher:         nil,
	}
	if err := app.ReloadConfig(context.Background(), bad); err == nil {
		t.Fatal("expected reload error for empty pusher")
	}
	if got := app.cfg().Interval; got != "30m" {
		t.Fatalf("old config should stay active, got %s", got)
	}
	if got := len(app.grabbersSnapshot()); got != 0 && got != 1 {
		t.Fatalf("unexpected grabber count: %d", got)
	}
	select {
	case <-app.reloadCh:
		t.Fatal("reload signal should not be emitted on failure")
	default:
	}
}
