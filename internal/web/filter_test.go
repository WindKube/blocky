package web

import (
	"testing"

	"blocky/internal/types"
)

func TestFilterDirection(t *testing.T) {
	out := types.FlowEvent{ContainerName: "web", DstIP: "1.2.3.4", DstPort: 53, Protocol: "udp", Name: "a.test"}
	in := types.FlowEvent{ContainerName: "web", DstIP: "10.0.0.3", DstPort: 53, Protocol: "udp", Direction: types.DirIngress, Reason: types.ReasonIngress}

	for _, view := range []string{"dns", "dashboard"} {
		f := DefaultFilterFor(view)
		if f.Matches(&in) {
			t.Errorf("%s view shows ingress", view)
		}
	}
	if f := DefaultFilterFor("dns"); !f.Matches(&out) {
		t.Error("dns view hides a query")
	}
	if f := DefaultFilterFor("traffic"); !f.Matches(&in) || !f.Matches(&out) {
		t.Error("traffic view filters by direction")
	}

	f, err := ParseFilterMessage([]byte(`{"direction":"ingress","container":"we"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Matches(&in) || f.Matches(&out) {
		t.Errorf("ingress filter %+v", f)
	}
	f, _ = ParseFilterMessage([]byte(`{"direction":["egress"]}`))
	if f.Matches(&in) || !f.Matches(&out) {
		t.Errorf("egress filter %+v", f)
	}
}
