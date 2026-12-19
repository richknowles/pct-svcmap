// Command gen-webui-table refreshes webui/apps.json from the community-scripts
// metadata database (the backend of https://community-scripts.org).
//
// Each record there carries the app's default web-UI port. Only live apps
// (not deleted or disabled) with a port are kept.
//
//	go generate ./webui
//
// or directly:
//
//	go run ./tools/gen-webui-table -o webui/apps.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const endpoint = "https://db.community-scripts.org/api/collections/script_scripts/records"

type record struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
	Port int    `json:"port"`
}

type page struct {
	Page       int      `json:"page"`
	TotalPages int      `json:"totalPages"`
	Items      []record `json:"items"`
}

func main() {
	out := flag.String("o", "apps.json", "output file")
	flag.Parse()

	client := &http.Client{Timeout: 60 * time.Second}
	var all []record
	for p := 1; ; p++ {
		q := url.Values{}
		q.Set("page", fmt.Sprint(p))
		q.Set("perPage", "500")
		q.Set("filter", "is_deleted=false && is_disabled=false && port>0")
		q.Set("fields", "slug,name,port")
		q.Set("sort", "slug")

		resp, err := client.Get(endpoint + "?" + q.Encode())
		if err != nil {
			log.Fatalf("fetch page %d: %v", p, err)
		}
		var pg page
		err = json.NewDecoder(resp.Body).Decode(&pg)
		resp.Body.Close()
		if err != nil {
			log.Fatalf("decode page %d: %v", p, err)
		}
		if resp.StatusCode != http.StatusOK {
			log.Fatalf("page %d: HTTP %d", p, resp.StatusCode)
		}
		all = append(all, pg.Items...)
		if p >= pg.TotalPages {
			break
		}
	}

	var apps []record
	for _, r := range all {
		r.Slug = strings.TrimSpace(r.Slug)
		r.Name = strings.TrimSpace(r.Name)
		if r.Slug != "" && r.Port > 0 && r.Port < 65536 {
			apps = append(apps, r)
		}
	}
	if len(apps) < 100 {
		log.Fatalf("only %d apps returned; refusing to overwrite %s", len(apps), *out)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Slug < apps[j].Slug })

	// One record per line keeps refreshes reviewable as a diff.
	var b strings.Builder
	b.WriteString("[\n")
	for i, a := range apps {
		line, _ := json.Marshal(a)
		b.Write(line)
		if i < len(apps)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("]\n")

	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d apps to %s\n", len(apps), *out)
}
