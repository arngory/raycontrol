package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

// A rollback and a restore leave the webhooks as the node has them now:
// one deleted, one with a new key and a queue, one made since.
func TestCarryWebhooks(t *testing.T) {
	ctx := context.Background()
	for _, restore := range []bool{false, true} {
		dir := t.TempDir()
		saved, current := filepath.Join(dir, "saved.db"), filepath.Join(dir, "current.db")
		s, err := Open(ctx, current)
		noErr(t, err)
		noErr(t, s.SetSetting(ctx, settingSPAParams, []byte(`{"node_id":"n1"}`)))
		all := Webhook{Events: []string{"user.*"}}
		deleted, kept := hook(t, s, all), hook(t, s, all)
		_, err = s.CreateUser(ctx, User{Name: "alice", Enabled: true})
		noErr(t, err)
		s.Close()
		copyFile(t, current, saved)

		s, err = Open(ctx, current)
		noErr(t, err)
		noErr(t, s.RotateWebhookKey(ctx, kept.ID, WebhookKey{Scheme: "v2a", Secret: []byte("new")}, 0, ""))
		noErr(t, s.SetUserEnabled(ctx, "alice", false))
		m, _, _, err := s.NextMessage(ctx, kept.ID)
		noErr(t, err)
		tried(t, s, kept.ID, m, Outcome{OK: true})
		want := queued(t, s, kept.ID)
		made, gone := hook(t, s, all), hook(t, s, all)
		noErr(t, s.DeleteWebhook(ctx, deleted.ID))
		noErr(t, s.DeleteWebhook(ctx, gone.ID))
		s.Close()

		var off []string
		if restore {
			r, err := CarryRestore(ctx, saved, current, "")
			noErr(t, err)
			if r.Foreign {
				t.Fatal("foreign: ", r.Newer)
			}
			off = r.Webhooks
		} else {
			noErr(t, CarryRevocations(ctx, saved, current))
		}
		s, err = Open(ctx, saved)
		noErr(t, err)
		ws, err := s.Webhooks(ctx)
		noErr(t, err)
		var names []string
		for _, w := range ws {
			if w.Live() {
				names = append(names, w.Name())
			} else if !slices.Contains(off, w.Name()) || w.Queued != 0 {
				t.Errorf("restore %v: %+v, said %v", restore, w, off)
			}
		}
		if !slices.Equal(names, []string{kept.Name(), made.Name()}) || restore != (len(ws) == 3) || restore != (len(off) == 1) {
			t.Errorf("restore %v: %v of %d, off %v", restore, names, len(ws), off)
		}
		if got := queued(t, s, kept.ID); len(want) != 2 || !slices.EqualFunc(got, want, func(a, b hookBody) bool { return a.Seq == b.Seq && a.Type == b.Type }) {
			t.Errorf("restore %v: queue %+v, want %+v", restore, got, want)
		}
		keys, err := s.WebhookKeys(ctx, kept.ID)
		noErr(t, err)
		if len(keys) != 1 || string(keys[0].Secret) != "new" {
			t.Errorf("restore %v: %d keys", restore, len(keys))
		}
		if w := hook(t, s, all); w.ID <= gone.ID {
			t.Errorf("restore %v: %s given again", restore, w.Name())
		}
		var orphans int
		noErr(t, s.db.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check WHERE "table" LIKE 'webhook%'`).Scan(&orphans))
		if orphans != 0 {
			t.Errorf("restore %v: %d rows without their webhook", restore, orphans)
		}
		s.Close()
	}
}
