// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
)

//go:embed assets/page.html assets/en.json assets/pt-BR.json
var assets embed.FS

// MarkerHeader identifies the page, so the page itself, and TunnelBoard's own
// diagnostics, can tell it from the real destination.
const MarkerHeader = "X-TunnelBoard-Unavailable"

var (
	pageTemplate = template.Must(template.ParseFS(assets, "assets/page.html"))
	catalogues   = loadCatalogues()
)

func loadCatalogues() map[string]map[string]string {
	loaded := map[string]map[string]string{}
	for locale := range Locales {
		raw, err := assets.ReadFile("assets/" + locale + ".json")
		if err != nil {
			panic(err)
		}
		var catalogue map[string]string
		if err := json.Unmarshal(raw, &catalogue); err != nil {
			panic(fmt.Sprintf("invalid unavailable-page catalogue %s: %v", locale, err))
		}
		for _, key := range []string{"document_title", "badge", "badge_progress", "title", "action_label", "requested", "retry", "automatic", "footer", "plain"} {
			if catalogue[key] == "" {
				panic(fmt.Sprintf("unavailable-page catalogue %s misses %s", locale, key))
			}
		}
		for reason := range Reasons {
			if catalogue["lead_"+reason] == "" || catalogue["action_"+reason] == "" {
				panic(fmt.Sprintf("unavailable-page catalogue %s misses reason %s", locale, reason))
			}
		}
		loaded[locale] = catalogue
	}
	return loaded
}

type view struct {
	Lang, DocumentTitle, Badge, Title, Lead, Action string
	ActionLabel, Tone                               string
	RequestedLabel, Requested, Retry, Automatic     string
	Footer, Nonce                                   string
}

// tone sets the page's accent: a connection already on its way needs only
// patience, every other reason needs the operator.
func tone(reason string) string {
	if reason == "starting" || reason == "reconnecting" {
		return "progress"
	}
	return "attention"
}

// pageRequest is what one response needs to know about the parked request.
type pageRequest struct {
	connection string
	reason     string
	locale     string
	requested  string
}

func text(catalogue map[string]string, key, connection string) string {
	return strings.ReplaceAll(catalogue[key], "{connection}", connection)
}

// writeResponse answers one request with 503 and never lets a browser cache the
// page as the real site.
func writeResponse(writer io.Writer, request *http.Request, page pageRequest) error {
	catalogue := catalogues[page.locale]
	if catalogue == nil {
		catalogue = catalogues["en"]
	}
	nonceBytes := make([]byte, 18)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	var body bytes.Buffer
	contentType := "text/plain; charset=utf-8"
	accept := strings.ToLower(request.Header.Get("Accept"))
	switch {
	case strings.Contains(accept, "text/html") || (accept == "" && request.Method == http.MethodGet && request.Header.Get("Sec-Fetch-Mode") == "navigate"):
		contentType = "text/html; charset=utf-8"
		pageTone := tone(page.reason)
		badge := catalogue["badge"]
		if pageTone == "progress" {
			badge = catalogue["badge_progress"]
		}
		if err := pageTemplate.Execute(&body, view{
			Lang:           page.locale,
			DocumentTitle:  catalogue["document_title"],
			Badge:          badge,
			Tone:           pageTone,
			ActionLabel:    catalogue["action_label"],
			Title:          text(catalogue, "title", page.connection),
			Lead:           text(catalogue, "lead_"+page.reason, page.connection),
			Action:         text(catalogue, "action_"+page.reason, page.connection),
			RequestedLabel: catalogue["requested"],
			Requested:      page.requested,
			Retry:          catalogue["retry"],
			Automatic:      catalogue["automatic"],
			Footer:         catalogue["footer"],
			Nonce:          nonce,
		}); err != nil {
			return err
		}
	case strings.Contains(accept, "application/json"):
		contentType = "application/json"
		encoded, err := json.Marshal(map[string]string{
			"error":      "vpn_not_connected",
			"connection": page.connection,
			"reason":     page.reason,
			"message":    text(catalogue, "plain", page.connection),
		})
		if err != nil {
			return err
		}
		body.Write(encoded)
		body.WriteByte('\n')
	default:
		body.WriteString(text(catalogue, "plain", page.connection))
		body.WriteByte('\n')
	}
	header := http.Header{}
	header.Set("Content-Type", contentType)
	header.Set("Content-Length", strconv.Itoa(body.Len()))
	header.Set("Cache-Control", "no-store, max-age=0")
	header.Set("Pragma", "no-cache")
	header.Set("Retry-After", "10")
	header.Set("Connection", "close")
	header.Set("Content-Language", page.locale)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	header.Set(MarkerHeader, "1")
	response := &http.Response{
		StatusCode:    http.StatusServiceUnavailable,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       request,
		Header:        header,
		ContentLength: int64(body.Len()),
		Close:         true,
		Body:          io.NopCloser(&body),
	}
	if request.Method == http.MethodHead {
		response.Body = http.NoBody
	}
	return response.Write(writer)
}
