package openvpn

import (
	"net/url"
	"strings"
)

const maxWebAuthURLLength = 1024

// WebAuthRequest describes an OpenVPN web-based authentication request
// delivered through INFO_PRE,WEB_AUTH or the deprecated INFO_PRE,OPEN_URL.
type WebAuthRequest struct {
	URL    string
	Flags  []string
	Legacy bool
}

// parseWebAuthControlMessage parses an INFO_PRE/INFO web authentication
// message. The server sends "INFO_PRE,WEB_AUTH:<flags>:<url>" (or the legacy
// "INFO_PRE,OPEN_URL:<url>") and keeps the connection pending until the user
// completes the web login and the server sends PUSH_REPLY.
func parseWebAuthControlMessage(msg string) (WebAuthRequest, bool) {
	var info string
	switch {
	case strings.HasPrefix(msg, "INFO_PRE,"):
		info = msg[len("INFO_PRE,"):]
	case strings.HasPrefix(msg, "INFO,"):
		info = msg[len("INFO,"):]
	default:
		return WebAuthRequest{}, false
	}

	switch {
	case strings.HasPrefix(info, "OPEN_URL:"):
		rawURL := strings.TrimSpace(info[len("OPEN_URL:"):])
		if !isValidWebAuthURL(rawURL) {
			return WebAuthRequest{}, false
		}
		return WebAuthRequest{URL: rawURL, Legacy: true}, true
	case strings.HasPrefix(info, "WEB_AUTH:"):
		rest := info[len("WEB_AUTH:"):]
		flagsEnd := strings.IndexByte(rest, ':')
		if flagsEnd < 0 {
			return WebAuthRequest{}, false
		}
		rawURL := strings.TrimSpace(rest[flagsEnd+1:])
		if !isValidWebAuthURL(rawURL) {
			return WebAuthRequest{}, false
		}
		return WebAuthRequest{
			URL:   rawURL,
			Flags: parseWebAuthFlags(rest[:flagsEnd]),
		}, true
	default:
		return WebAuthRequest{}, false
	}
}

func parseWebAuthFlags(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	flags := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			flags = append(flags, part)
		}
	}
	return flags
}

func isValidWebAuthURL(raw string) bool {
	if raw == "" || len(raw) > maxWebAuthURLLength || strings.ContainsAny(raw, "\r\n\x00") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "http") || strings.EqualFold(parsed.Scheme, "https")
}
