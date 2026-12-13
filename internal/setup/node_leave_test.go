package setup

import (
	"reflect"
	"testing"

	"kedgr/internal/swarmjoin"
)

func TestMergeNodeResolve(t *testing.T) {
	swarm := swarmjoin.NodeResolveMatch{NodeID: "one", Role: "worker", InSwarm: true, State: "down", Availability: "drain"}
	registered := swarmjoin.NodeResolveMatch{NodeID: "one", Registered: true}
	combined := swarm
	combined.Registered = true
	other := swarmjoin.NodeResolveMatch{NodeID: "two", Registered: true}
	reply := func(matches ...swarmjoin.NodeResolveMatch) swarmjoin.NodeResolveReply {
		return swarmjoin.NodeResolveReply{Matches: matches}
	}
	for _, tc := range []struct {
		name       string
		a, b, want swarmjoin.NodeResolveReply
	}{
		{"same node", reply(swarm), reply(registered), reply(combined)},
		{"same node reversed", reply(registered), reply(swarm), reply(combined)},
		{"different nodes", reply(swarm), reply(other), swarmjoin.NodeResolveReply{Matches: []swarmjoin.NodeResolveMatch{swarm, other}, Ambiguous: true}},
		{"ambiguous first", swarmjoin.NodeResolveReply{Matches: []swarmjoin.NodeResolveMatch{swarm}, Ambiguous: true}, reply(), swarmjoin.NodeResolveReply{Matches: []swarmjoin.NodeResolveMatch{swarm}, Ambiguous: true}},
		{"ambiguous second", reply(swarm), swarmjoin.NodeResolveReply{Ambiguous: true}, swarmjoin.NodeResolveReply{Matches: []swarmjoin.NodeResolveMatch{swarm}, Ambiguous: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeA, beforeB := reply(append([]swarmjoin.NodeResolveMatch(nil), tc.a.Matches...)...), reply(append([]swarmjoin.NodeResolveMatch(nil), tc.b.Matches...)...)
			beforeA.Ambiguous, beforeB.Ambiguous = tc.a.Ambiguous, tc.b.Ambiguous
			got := mergeNodeResolve(tc.a, tc.b)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("merge = %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.a, beforeA) || !reflect.DeepEqual(tc.b, beforeB) {
				t.Fatal("merge mutated an input")
			}
		})
	}
}
