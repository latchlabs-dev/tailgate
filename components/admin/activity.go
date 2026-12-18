package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"time"
)

type activityFeed struct {
	Running bool      `json:"running"`
	Host    string    `json:"host"`
	Updated time.Time `json:"updated"`
	Flows   []struct {
		At       time.Time `json:"at"`
		Local    string    `json:"local"`
		Peer     string    `json:"peer"`
		Protocol string    `json:"protocol"`
		Sent     uint64    `json:"sent"`
		Received uint64    `json:"received"`
	} `json:"flows"`
	Commands []struct {
		At      time.Time `json:"at"`
		Account string    `json:"account"`
		Session string    `json:"session"`
		UID     uint32    `json:"uid"`
		Program string    `json:"program"`
	} `json:"commands"`
}

// Only called after the administrator session check. Read an atomic, private
// export and return only fields in the activity schema, never raw audit records.
func (a *app) activity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, 405, "Use GET")
		return
	}
	if a.o.demo || a.o.activityFile == "" {
		fail(w, 404, "Activity monitoring is not configured")
		return
	}
	feed, ok := readActivity(a.o.activityFile)
	if !ok {
		fail(w, 503, "Activity feed is unavailable or stale")
		return
	}
	respond(w, 200, feed)
}

func readActivity(path string) (activityFeed, bool) {
	var feed activityFeed
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0027 != 0 || st.Size() > 256<<10 {
		return feed, false
	}
	f, err := os.Open(path)
	if err != nil {
		return feed, false
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return feed, false
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil || len(b) > 256<<10 || json.Unmarshal(b, &feed) != nil {
		return feed, false
	}
	age := time.Since(feed.Updated)
	return feed, age >= -5*time.Second && age < 30*time.Second && feed.Host != "" && feed.Commands != nil && feed.Flows != nil && len(feed.Commands) <= 300 && len(feed.Flows) <= 300
}
