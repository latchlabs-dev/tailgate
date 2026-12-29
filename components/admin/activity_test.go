package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateActivity(t *testing.T) {
	a := testApp(t, "http://127.0.0.1:18090", false)
	file := filepath.Join(t.TempDir(), "feed")
	a.o.activityFile = file
	admin, _ := authorized(t, a)
	member, _ := memberSession(t, a, "member@example.com", "m1", true)
	check := func(cookie string, status int) {
		t.Helper()
		w := call(a, "GET", "/api/activity", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != status || strings.Contains(w.Body.String(), "secret") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d, expected %d", w.Code, status)
		}
	}
	check("", 401)
	check(member, 403)
	check(admin, 503)
	write := func(at time.Time) {
		data := fmt.Sprintf(`{"host":"fixture","updated":"%s","commands":[{"program":"test","args":"secret"}],"flows":[]}`, at.Format(time.RFC3339))
		if err := os.WriteFile(file, []byte(data), 0640); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now().Add(-time.Minute))
	check(admin, 503)
	write(time.Now())
	check(admin, 200)
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	check(admin, 503)
}
