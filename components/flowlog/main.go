// flowlog operates as either a private HTTPS receiver or a Linux TUN observer.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"tailscale.com/logtail"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logid"
)

const collection = "tailtraffic.log.tailscale.io"
const path = "/c/" + collection + "/"

type identity struct {
	Node  tailcfg.StableNodeID
	Local netip.Addr
	Mesh  netip.Prefix
}

type config struct {
	Endpoint    netip.AddrPort
	Certificate string
	// Receiver only. Keys are SHA-256 hashes of the decoded private stream IDs.
	TLSKey  string
	Output  string
	Streams map[string]identity
	// Observer only.
	Interface string
	Reporter  identity
	PrivateID logid.PrivateID
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
var nodeName = regexp.MustCompile("^[A-Za-z0-9_-]{1,100}$")

func (id identity) valid() bool {
	return nodeName.MatchString(string(id.Node)) && id.Mesh == id.Mesh.Masked() &&
		id.Mesh.Bits() >= 10 && cgnat.Contains(id.Local) && id.Mesh.Contains(id.Local)
}
func digest(k logid.PrivateID) string { return fmt.Sprintf("%x", sha256.Sum256(k[:])) }

func (c config) valid(mode string) bool {
	a := c.Endpoint.Addr()
	if !(a.IsLoopback() || cgnat.Contains(a)) || a.Zone() != "" || c.Endpoint.Port() == 0 || c.Certificate == "" {
		return false
	}
	switch mode {
	case "collect":
		if c.Output == "" || c.TLSKey == "" || len(c.Streams) == 0 || !c.PrivateID.IsZero() {
			return false
		}
		for k, id := range c.Streams {
			b, err := hex.DecodeString(k)
			if err != nil || len(b) != 32 || !id.valid() || (!a.IsLoopback() && !id.Mesh.Contains(a)) {
				return false
			}
		}
		return true
	case "observe":
		return c.Interface != "" && c.Reporter.valid() && (a.IsLoopback() || c.Reporter.Mesh.Contains(a)) && !c.PrivateID.IsZero() && len(c.Streams) == 0 && c.TLSKey == ""
	}
	return false
}

func (c config) uploader() (logtail.Config, error) {
	pem, err := os.ReadFile(c.Certificate)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return logtail.Config{}, errors.New("invalid collector certificate")
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}},
	}
	return logtail.Config{BaseURL: "https://" + c.Endpoint.String(), HTTPC: client, PrivateID: c.PrivateID,
		Collection: collection, CompressLogs: true, Stderr: io.Discard}, nil
}

func run(mode, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return errors.New("cannot open config")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1<<20 {
		return errors.New("need private regular config file")
	}
	data, err := io.ReadAll(f)
	var c config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || !c.valid(mode) {
		return errors.New("invalid configuration")
	}
	if mode == "collect" {
		key, e := os.Stat(c.TLSKey)
		if e != nil || !key.Mode().IsRegular() || key.Mode().Perm()&0077 != 0 {
			return errors.New("need private TLS key")
		}
		dir, e := os.Stat(filepath.Dir(c.Output))
		if e != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
			return errors.New("need private output directory")
		}
		h := newReceiver(c.Streams, c.Output)
		server := &http.Server{Addr: c.Endpoint.String(), Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
		return server.ListenAndServeTLS(c.Certificate, c.TLSKey)
	}
	u, err := c.uploader()
	if err != nil {
		return err
	}
	return observe(c, u)
}
func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: flowlog collect|observe CONFIG")
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}
