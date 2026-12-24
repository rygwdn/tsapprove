package app

import (
	"strings"
	"testing"
)

func TestServiceWorkerNotificationClickHandsOffSameOriginTarget(t *testing.T) {
	sw := source(t, "sw.js")
	for _, required := range []string{
		"event.preventDefault()",
		"self.TSApproveHandoff.save(",
		"client.postMessage({ type: \"tsapprove-notification-click\", url: target })",
		"self.clients.openWindow(target)",
	} {
		if !strings.Contains(sw, required) {
			t.Errorf("service worker notification click handler is missing %q", required)
		}
	}

	handoff := source(t, "handoff.js")
	for _, required := range []string{
		"url.origin !== root.location.origin",
		"navigator.serviceWorker.addEventListener(\"message\"",
		"window.TSApproveHandoff.consume()",
		"MAX_AGE_MS",
	} {
		if !strings.Contains(handoff, required) {
			t.Errorf("page handoff is missing %q", required)
		}
	}
}
