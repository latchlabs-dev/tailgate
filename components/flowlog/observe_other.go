//go:build !linux

package main

import (
	"errors"
	"tailscale.com/logtail"
)

func observe(config, logtail.Config) error { return errors.New("observation requires Linux") }
