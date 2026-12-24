package stateres

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

func TestAuthChain(t *testing.T) {
	t.Run("chain elides unknown events", func(t *testing.T) {
		evts := map[id.EventID][]id.EventID{
			"$A": {},
			"$B": {"$A"},
			"$C": {"$B", "$A"},
			"$D": {"$B", "$C", "$1"},
		}
		fetchCounts := make(map[id.EventID]int)
		eventGetter := func(ctx context.Context, eventID id.EventID) (*pdu.PDU, error) {
			fetchCounts[eventID]++
			x, ok := evts[eventID]
			if !ok {
				return nil, nil
			}
			return &pdu.PDU{AuthEvents: x}, nil
		}
		memo := make(map[id.EventID][]id.EventID)
		chain, err := authChain(t.Context(), "$D", eventGetter, memo)
		assert.NoError(t, err)
		assert.Contains(t, chain, id.EventID("$A"))
		assert.Contains(t, chain, id.EventID("$B"))
		assert.Contains(t, chain, id.EventID("$C"))
		assert.NotContains(t, chain, id.EventID("$D")) // Auth chains shouldn't reference their tail
		assert.NotContains(t, chain, id.EventID("$1")) // They also shouldn't reference unknown events

		// Ensure that cached auth chain lookups are sane
		_, err = authChain(t.Context(), "$C", eventGetter, memo)
		assert.NoError(t, err)
		assert.Equal(t, 1, fetchCounts["$A"])
		assert.Equal(t, 1, fetchCounts["$B"])
	})
}
